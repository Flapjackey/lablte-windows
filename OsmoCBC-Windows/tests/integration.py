# SPDX-License-Identifier: AGPL-3.0-or-later
import contextlib
import http.client
import json
import signal
import socket
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path


HOST = "127.0.0.1"
API = "/api/ecbe/v1"
MESSAGE = {
    "cbe_name": "loopback fixture",
    "repetition_period": 30,
    "num_of_bcast": 1,
    "scope": {"scope_plmn": {}},
    "smscb_message": {
        "message_id": 43,
        "serial_nr": {"serial_nr_encoded": 16752},
        "payload": {"payload_encoded": {"dcs": 1, "pages": ["41"]}},
    },
}


def free_ports(count, kind=socket.SOCK_STREAM):
    with contextlib.ExitStack() as stack:
        sockets = [stack.enter_context(socket.socket(socket.AF_INET, kind)) for _ in range(count)]
        for handle in sockets:
            handle.bind((HOST, 0))
        return [handle.getsockname()[1] for handle in sockets]


def request(port, method, path, status, data=None):
    connection = http.client.HTTPConnection(HOST, port, timeout=9)
    try:
        body = json.dumps(data) if data is not None else None
        connection.request(method, path, body, {"Content-Type": "application/json"})
        response = connection.getresponse()
        result = response.read().decode()
        assert response.status == status, (method, path, response.status, result)
        return result
    finally:
        connection.close()


def wait_for(check, process):
    deadline = time.monotonic() + 6
    while time.monotonic() < deadline:
        assert process.poll() is None, f"process exited with {process.returncode}"
        try:
            if check():
                return
        except OSError:
            pass
        time.sleep(0.03)
    raise AssertionError("timed out waiting for listener or peer")


@contextlib.contextmanager
def process(exe, arguments, directory, name):
    log = directory / (name + ".log")
    with log.open("wb") as stream:
        child = subprocess.Popen([exe, *arguments], cwd=directory, stdout=stream, stderr=subprocess.STDOUT,
                                 creationflags=subprocess.CREATE_NEW_PROCESS_GROUP)
        try:
            yield child
        except BaseException:
            stream.flush()
            print(log.read_text(errors="replace"), file=sys.stderr)
            raise
        finally:
            if child.poll() is None:
                try:
                    child.send_signal(signal.CTRL_BREAK_EVENT)
                    child.wait(3)
                except (OSError, subprocess.TimeoutExpired):
                    child.kill()
                    child.wait(3)


def frame(kind, body=b""):
    return bytes([kind]) + len(body).to_bytes(3, "big") + body


def read_pdu(stream):
    header = stream.read(4)
    assert len(header) == 4, header
    body = stream.read(int.from_bytes(header[1:], "big"))
    assert len(body) == int.from_bytes(header[1:], "big")
    return header[0], body


def verify_udp_bind(child, port):
    rows = subprocess.check_output(["netstat.exe", "-ano", "-p", "udp"], text=True, errors="replace")
    addresses = [
        columns[1] for line in rows.splitlines()
        if len(columns := line.split()) == 4 and columns[0] == "UDP" and
        columns[1].endswith(f":{port}") and columns[-1] == str(child.pid)
    ]
    assert addresses == [f"{HOST}:{port}"], addresses


def cbsp_test(exe, directory):
    api, radio, vty = free_ports(3)
    config = directory / "cbsp.cfg"
    config.write_text(f"""cbc
 ecbe
  local-port {api}
 vty
  local-port {vty}
 cbsp
  local-port {radio}
 peer cbsp fixture-bsc
  mode server
  remote-ip {HOST}
""", encoding="utf-8")
    with process(exe, ["-c", str(config)], directory, "cbc-2g") as cbc:
        wait_for(lambda: request(api, "GET", "/health", 200), cbc)
        dashboard = request(api, "GET", "/", 200)
        assert "Сервер работает" in dashboard and "Сообщений пока нет" in dashboard
        with socket.create_connection((HOST, radio), timeout=7) as bsc, bsc.makefile("rb") as stream:
            assert read_pdu(stream) == (0x10, bytes.fromhex("04000106"))
            # Fragment one TCP PDU to exercise reassembly before the peer is marked ready.
            ack = frame(0x11, bytes.fromhex("04000106"))
            bsc.sendall(ack[:3])
            bsc.sendall(ack[3:])
            wait_for(lambda: json.loads(request(api, "GET", API + "/peers", 200))[0]["state"] == "ready", cbc)
            with ThreadPoolExecutor(max_workers=1) as executor:
                create = executor.submit(request, api, "POST", API + "/message", 201,
                                         dict(MESSAGE, cbe_name="Локальный <узел>"))
                kind, body = read_pdu(stream)
                assert kind == 1 and body.startswith(bytes.fromhex("0e002b03417004000106"))
                bsc.sendall(frame(2, bytes.fromhex("0e002b034171")))
                time.sleep(0.05)
                assert not create.done()
                bsc.sendall(frame(2, bytes.fromhex("0e002b034170")))
                assert create.result(7) == "Created"
                dashboard = request(api, "GET", "/", 200)
                assert "fixture-bsc" in dashboard and "Подтверждено" in dashboard
                assert "Локальный &lt;узел&gt;" in dashboard and "Локальный <узел>" not in dashboard
                request(api, "POST", API + "/message", 409, MESSAGE)
                request(api, "DELETE", API + "/message/43garbage", 400)
                invalid = dict(MESSAGE, repetition_period=4294967296)
                request(api, "POST", API + "/message", 400, invalid)
                status = executor.submit(request, api, "GET", API + "/message/43?refresh=1", 200)
                assert read_pdu(stream) == (0x0a, bytes.fromhex("0e002b024170040001061200"))
                bsc.sendall(frame(0x0b, bytes.fromhex("0e002b024170080001061200")))
                assert json.loads(status.result(7))["peers"]["fixture-bsc"]["status_query"]["status"] == "accepted"
                failed = executor.submit(request, api, "DELETE", API + "/message/43", 503)
                assert read_pdu(stream) == (4, bytes.fromhex("0e002b024170040001061200"))
                bsc.sendall(frame(6, bytes.fromhex("0e002b024170090002060e")))
                assert "unconfirmed" in failed.result(7)
                remove = executor.submit(request, api, "DELETE", API + "/message/43", 200)
                assert read_pdu(stream)[0] == 4
                # Another attempt already stopped the message on the BSC.
                bsc.sendall(frame(6, bytes.fromhex("0e002b0241700900020602")))
                assert remove.result(7) == "OK"
            request(api, "DELETE", API + "/message/43", 404)
            assert json.loads(request(api, "GET", API + "/message/43", 200))["state"] == "expired"
        with socket.create_connection((HOST, vty), timeout=3) as console:
            assert b"OsmoCBC" in console.recv(256)
            console.sendall(b"delete message expired id 43\r\n")
            assert b"Deleted" in console.recv(256)
        request(api, "GET", API + "/message/43", 404)


def outgoing_cbsp_test(exe, directory):
    api, radio = free_ports(2)
    config = directory / "outgoing.cfg"
    config.write_text(f"""cbc
 ecbe
  local-port {api}
 vty
  local-port 0
 peer cbsp fixture-bsc
  mode client
  remote-ip {HOST}
  remote-port {radio}
""", encoding="utf-8")
    with socket.socket() as bsc:
        bsc.bind((HOST, radio))
        bsc.listen(2)
        bsc.settimeout(7)
        with process(exe, ["-c", str(config)], directory, "cbc-2g-client") as cbc:
            handle, _ = bsc.accept()
            with handle, handle.makefile("rb") as stream:
                handle.settimeout(7)
                assert read_pdu(stream) == (0x10, bytes.fromhex("04000106"))
                handle.sendall(frame(0x11, bytes.fromhex("04000106")))
                wait_for(lambda: json.loads(request(api, "GET", API + "/peers", 200))[0]["state"] == "ready", cbc)


def sbcap_test(exe, fixture, directory):
    api, radio = free_ports(2)
    cbc_udp, mme_udp = free_ports(2, socket.SOCK_DGRAM)
    config = directory / "sbcap.cfg"
    config.write_text(f"""cbc
 ecbe
  local-port {api}
 vty
  local-port 0
 sbcap
  local-port {radio}
  local-udp-port {cbc_udp}
 peer sbcap fixture-mme
  mode server
  remote-ip {HOST}
""", encoding="utf-8")
    with process(exe, ["-c", str(config)], directory, "cbc-lte") as cbc:
        wait_for(lambda: request(api, "GET", "/health", 200), cbc)
        with process(fixture, ["sctp-peer", str(radio), str(cbc_udp), str(mme_udp)], directory, "mme") as peer:
            wait_for(lambda: json.loads(request(api, "GET", API + "/peers", 200))[0]["state"] == "ready", peer)
            verify_udp_bind(cbc, cbc_udp)
            verify_udp_bind(peer, mme_udp)
            request(api, "POST", API + "/message", 201, MESSAGE)
            result = json.loads(request(api, "GET", API + "/message/43", 200))
            assert result["peers"]["fixture-mme"]["status"] == "accepted", result
            request(api, "DELETE", API + "/message/43", 200)
            assert peer.wait(7) == 0


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="cbc-windows-") as directory:
        root = Path(directory)
        cbsp_test(sys.argv[1], root)
        outgoing_cbsp_test(sys.argv[1], root)
        sbcap_test(sys.argv[1], sys.argv[2], root)
