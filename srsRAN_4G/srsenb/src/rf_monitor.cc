// SPDX-License-Identifier: AGPL-3.0-or-later

#include "rf_monitor.h"
#include "srsran/adt/scope_exit.h"
#include "srsran/phy/dft/dft.h"
#include "srsran/support/socket_headers.h"
#include <commctrl.h>
#include <uhd/usrp/multi_usrp.hpp>
#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cmath>
#include <complex>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <fstream>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace srsenb {
namespace {

using namespace std::chrono;
using iq = std::complex<float>;
constexpr size_t fft_size = 512;
constexpr double rate_hz = 5760000;
constexpr float meter_floor = -110;
constexpr float two_pi = 6.28318530718f;

struct radio_reading {
  std::array<float, fft_size> spectrum{};
  float rms_dbfs = meter_floor;
  float peak_dbfs = meter_floor;
  double gain_db = 0;
  int max_gain_db = 0;
  uint64_t rx_samples = 0;
  uint64_t tx_samples = 0;
  uint64_t rx_errors = 0;
  uint64_t tx_errors = 0;
  std::string status = "Opening B210";
  bool ready = false;
  bool transmitting = false;

  radio_reading() { spectrum.fill(meter_floor); }
};

float power_db(float power)
{
  return std::max(meter_floor, 10.0f * std::log10(std::max(power, 1.0e-12f)));
}

class rf_monitor
{
public:
  rf_monitor(std::string iq_path_, double center_mhz_, const char* capture_path) :
    iq_path(std::move(iq_path_)), center_mhz(center_mhz_),
    capture(capture_path ? capture_path : ""), worker([this]() { run(); })
  {}

  ~rf_monitor()
  {
    running = false;
    worker.join();
  }

  void transmit(bool enable) { tx_enabled = enable; }
  void set_gain(int value) { target_gain = value; }
  bool tx_requested() const { return tx_enabled; }
  double frequency_mhz() const { return center_mhz; }
  int requested_gain() const { return target_gain; }

  radio_reading read()
  {
    std::lock_guard<std::mutex> lock(data_mutex);
    auto result = latest;
    result.tx_samples = tx_samples;
    result.tx_errors = tx_errors;
    result.gain_db = applied_gain;
    result.transmitting = transmitting;
    return result;
  }

private:
  std::vector<iq> load_waveform() const
  {
    std::ifstream file(iq_path, std::ios::binary);
    if (!file) {
      throw std::runtime_error("Could not open the complex-float LTE waveform");
    }
    // Load complete 10 ms LTE frames, at most 400 ms.
    constexpr size_t frame_samples = rate_hz / 100;
    std::vector<iq> waveform(frame_samples * 40);
    file.read(reinterpret_cast<char*>(waveform.data()), waveform.size() * sizeof(iq));
    waveform.resize(file.gcount() / (frame_samples * sizeof(iq)) * frame_samples);
    if (waveform.empty()) {
      throw std::runtime_error("The IQ file must contain at least one 10 ms frame at 5.76 MS/s");
    }
    return waveform;
  }

  void run()
  {
    try {
      const auto waveform = load_waveform();
      auto radio = uhd::usrp::multi_usrp::make(
          "type=b200,num_recv_frames=128,num_send_frames=64,master_clock_rate=23040000");
      if (!running) {
        return;
      }
      radio->set_tx_subdev_spec(uhd::usrp::subdev_spec_t("A:A"));
      radio->set_rx_subdev_spec(uhd::usrp::subdev_spec_t("A:B"));
      radio->set_tx_antenna("TX/RX");
      radio->set_rx_antenna("RX2");
      radio->set_tx_rate(rate_hz);
      radio->set_rx_rate(rate_hz);
      radio->set_tx_freq(uhd::tune_request_t(center_mhz * 1.0e6));
      radio->set_rx_freq(uhd::tune_request_t(center_mhz * 1.0e6));
      radio->set_rx_gain(18);

      const int max_gain = static_cast<int>(std::floor(radio->get_tx_gain_range().stop()));
      const auto rx = radio->get_rx_stream(uhd::stream_args_t("fc32", "sc16"));
      const auto tx = radio->get_tx_stream(uhd::stream_args_t("fc32", "sc16"));
      uhd::stream_cmd_t start(uhd::stream_cmd_t::STREAM_MODE_START_CONTINUOUS);
      start.stream_now = true;
      rx->issue_stream_cmd(start);
      auto stop_rx = srsran::make_scope_exit([&]() {
        try {
          rx->issue_stream_cmd(uhd::stream_cmd_t(uhd::stream_cmd_t::STREAM_MODE_STOP_CONTINUOUS));
        } catch (const std::exception&) {
        }
      });

      srsran_dft_plan_t fft{};
      if (srsran_dft_plan_c(&fft, fft_size, SRSRAN_DFT_FORWARD) != SRSRAN_SUCCESS) {
        throw std::runtime_error("Could not start the spectrum FFT");
      }
      auto free_fft = srsran::make_scope_exit([&]() { srsran_dft_plan_free(&fft); });
      HANDLE capture_file = INVALID_HANDLE_VALUE;
      if (!capture.empty()) {
        capture_file = CreateFileA(capture.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (capture_file == INVALID_HANDLE_VALUE) {
          throw std::runtime_error("Could not create the received IQ recording. Use a new file path.");
        }
      }
      auto close_capture = srsran::make_scope_exit([&]() {
        if (capture_file != INVALID_HANDLE_VALUE) {
          CloseHandle(capture_file);
        }
      });

      {
        std::lock_guard<std::mutex> lock(data_mutex);
        latest.ready = true;
        latest.max_gain_db = max_gain;
        latest.status = "RX active";
      }
      std::thread tx_worker([&]() {
        try {
          send_waveform(*radio, *tx, waveform, max_gain);
        } catch (const std::exception& e) {
          fail(e.what());
        }
      });
      auto join_tx = srsran::make_scope_exit([&]() {
        running = false;
        tx_worker.join();
      });
      receive_waveform(*rx, fft, capture_file);
    } catch (const std::exception& e) {
      fail(e.what());
    }
  }

  void fail(const char* error)
  {
    std::lock_guard<std::mutex> lock(data_mutex);
    latest.status = error;
    latest.ready = false;
    running = false;
  }

  void send_waveform(uhd::usrp::multi_usrp& radio,
                     uhd::tx_streamer& stream,
                     const std::vector<iq>& waveform,
                     int max_gain)
  {
    bool burst_started = false;
    auto end_burst = [&]() {
      if (burst_started) {
        uhd::tx_metadata_t metadata;
        metadata.end_of_burst = true;
        stream.send(waveform.data(), 0, metadata, 0.2);
        burst_started = false;
        transmitting = false;
      }
    };
    auto end_on_exit = srsran::make_scope_exit([&]() {
      try {
        end_burst();
      } catch (const std::exception&) {
      }
      transmitting = false;
    });

    size_t cursor = 0;
    int last_gain = -1;
    while (running) {
      if (!tx_enabled) {
        end_burst();
        cursor = 0;
        std::this_thread::sleep_for(milliseconds(15));
        continue;
      }
      const int next_gain = std::min(max_gain, std::max(0, target_gain.load()));
      if (last_gain != next_gain) {
        radio.set_tx_gain(next_gain);
        applied_gain = radio.get_tx_gain();
        last_gain = next_gain;
      }
      uhd::tx_metadata_t metadata;
      metadata.start_of_burst = !burst_started;
      const size_t count = std::min<size_t>(8192, waveform.size() - cursor);
      const size_t sent = stream.send(waveform.data() + cursor, count, metadata, 0.2);
      if (sent > 0) {
        cursor = (cursor + sent) % waveform.size();
        tx_samples += sent;
        burst_started = true;
        transmitting = true;
      }
      if (sent < count) {
        ++tx_errors;
      }
      uhd::async_metadata_t event;
      while (stream.recv_async_msg(event, 0.0)) {
        if (event.event_code != uhd::async_metadata_t::EVENT_CODE_BURST_ACK) {
          ++tx_errors;
        }
      }
    }
  }

  void receive_waveform(uhd::rx_streamer& stream, srsran_dft_plan_t& fft, HANDLE file)
  {
    std::array<float, fft_size> window;
    float window_sum = 0;
    for (size_t i = 0; i != window.size(); ++i) {
      window[i] = 0.5f * (1.0f - std::cos(two_pi * i / fft_size));
      window_sum += window[i];
    }
    std::vector<iq> buffer(8 * fft_size);
    std::array<cf_t, fft_size> input{}, output{};
    const auto window_energy = window_sum * window_sum;
    uint64_t received = 0;
    uint64_t errors = 0;
    size_t recorded = 0;
    auto next_update = steady_clock::now();
    while (running) {
      uhd::rx_metadata_t metadata;
      const auto count = stream.recv(buffer.data(), buffer.size(), metadata, 0.1);
      if (metadata.error_code != uhd::rx_metadata_t::ERROR_CODE_NONE) {
        ++errors;
      }
      if (count != 0 && received == 0) {
        std::printf("RX active: RF B RX2, %.3f MHz, %.2f MS/s\n", center_mhz, rate_hz / 1.0e6);
        std::fflush(stdout);
      }
      received += count;
      if (file != INVALID_HANDLE_VALUE && count != 0 && transmitting && recorded < static_cast<size_t>(rate_hz)) {
        const auto write_count = std::min(count, static_cast<size_t>(rate_hz) - recorded);
        const auto byte_count = static_cast<DWORD>(write_count * sizeof(iq));
        DWORD written = 0;
        if (!WriteFile(file, buffer.data(), byte_count, &written, nullptr) || written != byte_count) {
          throw std::runtime_error("Could not write the received IQ recording");
        }
        recorded += write_count;
      }
      const auto now = steady_clock::now();
      if (now < next_update || count < fft_size) {
        continue;
      }
      next_update = now + milliseconds(80);

      std::array<float, fft_size> powers{};
      float total = 0;
      float peak = 0;
      for (size_t i = 0; i != count; ++i) {
        const float power = std::norm(buffer[i]);
        total += power;
        peak = std::max(peak, power);
      }
      const size_t blocks = count / fft_size;
      for (size_t block = 0; block != blocks; ++block) {
        for (size_t bin = 0; bin != fft_size; ++bin) {
          const iq sample = buffer[block * fft_size + bin] * window[bin];
          __real__ input[bin] = sample.real();
          __imag__ input[bin] = sample.imag();
        }
        srsran_dft_run_c(&fft, input.data(), output.data());
        for (size_t bin = 0; bin != fft_size; ++bin) {
          const cf_t value = output[(bin + fft_size / 2) % fft_size];
          powers[bin] += __real__ value * __real__ value + __imag__ value * __imag__ value;
        }
      }
      for (float& bin : powers) {
        bin = power_db(bin / (blocks * window_energy));
      }
      std::lock_guard<std::mutex> lock(data_mutex);
      latest.spectrum = powers;
      latest.rms_dbfs = power_db(total / count);
      latest.peak_dbfs = power_db(peak);
      latest.rx_samples = received;
      latest.rx_errors = errors;
    }
  }

  const std::string iq_path;
  const double center_mhz;
  const std::string capture;
  std::atomic<bool> running{true};
  std::atomic<bool> tx_enabled{false};
  std::atomic<bool> transmitting{false};
  std::atomic<int> target_gain{20};
  std::atomic<double> applied_gain{0};
  std::atomic<uint64_t> tx_samples{0};
  std::atomic<uint64_t> tx_errors{0};
  std::mutex data_mutex;
  radio_reading latest;
  std::thread worker;
};

int measure(rf_monitor& monitor, int gain)
{
  const auto deadline = steady_clock::now() + seconds(30);
  radio_reading reading;
  do {
    reading = monitor.read();
    if (!reading.ready && reading.status != "Opening B210") {
      std::fprintf(stderr, "%s\n", reading.status.c_str());
      return 1;
    }
    if (reading.rx_samples != 0) {
      break;
    }
    std::this_thread::sleep_for(milliseconds(100));
  } while (steady_clock::now() < deadline);
  if (!reading.ready || reading.rx_samples == 0) {
    std::fputs("B210 did not deliver RX samples within 30 seconds\n", stderr);
    return 1;
  }

  std::this_thread::sleep_for(milliseconds(300));
  const auto off = monitor.read();
  std::printf("TX off: RX %.1f dBFS RMS, %.1f dBFS peak\n", off.rms_dbfs, off.peak_dbfs);
  monitor.set_gain(gain);
  monitor.transmit(true);
  std::this_thread::sleep_for(milliseconds(1300));
  const auto on = monitor.read();
  monitor.set_gain(std::max(0, gain - 10));
  std::this_thread::sleep_for(milliseconds(550));
  const auto reduced = monitor.read();
  monitor.transmit(false);
  std::this_thread::sleep_for(milliseconds(350));
  const auto final = monitor.read();
  std::printf("TX gain %.1f: RX %.1f dBFS RMS, %.1f dBFS peak, delta %.1f dB\n",
              on.gain_db, on.rms_dbfs, on.peak_dbfs, on.rms_dbfs - off.rms_dbfs);
  std::printf("TX gain %.1f: RX %.1f dBFS RMS, delta from first gain %+.1f dB\n",
              reduced.gain_db, reduced.rms_dbfs, reduced.rms_dbfs - on.rms_dbfs);
  std::printf("TX off: RX %.1f dBFS RMS; TX samples %llu, RX samples %llu; RX/TX errors %llu/%llu\n",
              final.rms_dbfs, static_cast<unsigned long long>(final.tx_samples),
              static_cast<unsigned long long>(final.rx_samples), static_cast<unsigned long long>(final.rx_errors),
              static_cast<unsigned long long>(final.tx_errors));
  return final.ready && final.tx_samples != 0 && !final.transmitting ? 0 : 1;
}

constexpr int tx_button_id = 100;
constexpr int main_padding = 16;
constexpr wchar_t window_class[] = L"SrsenbRfMonitor";

class monitor_window
{
public:
  explicit monitor_window(rf_monitor& radio_) : radio(radio_) {}

  int run()
  {
    INITCOMMONCONTROLSEX controls{sizeof(controls), ICC_BAR_CLASSES};
    if (!InitCommonControlsEx(&controls)) {
      std::fputs("Could not initialize the gain control\n", stderr);
      return 1;
    }

    const HINSTANCE instance = GetModuleHandleW(nullptr);
    WNDCLASSW type{};
    type.hInstance = instance;
    type.hCursor = LoadCursorW(nullptr, MAKEINTRESOURCEW(32512));
    type.hbrBackground = GetSysColorBrush(COLOR_WINDOW);
    type.lpszClassName = window_class;
    type.lpfnWndProc = dispatch;
    if (!RegisterClassW(&type)) {
      std::fputs("Could not register the RF monitor window\n", stderr);
      return 1;
    }

    const HWND window = CreateWindowExW(0, window_class, L"B210 LTE RF monitor", WS_OVERLAPPEDWINDOW,
                                        CW_USEDEFAULT, CW_USEDEFAULT, 870, 465, nullptr, nullptr, instance, this);
    if (!window) {
      std::fputs("Could not open the RF monitor window\n", stderr);
      return 1;
    }
    ShowWindow(window, SW_SHOWNORMAL);
    MSG message;
    BOOL result;
    while ((result = GetMessageW(&message, nullptr, 0, 0)) > 0) {
      if (!IsDialogMessageW(window, &message)) {
        TranslateMessage(&message);
        DispatchMessageW(&message);
      }
    }
    return result < 0 ? 1 : 0;
  }

private:
  static LRESULT CALLBACK dispatch(HWND window, UINT message, WPARAM wparam, LPARAM lparam)
  {
    if (message == WM_NCCREATE) {
      const auto* create = reinterpret_cast<const CREATESTRUCTW*>(lparam);
      SetWindowLongPtrW(window, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(create->lpCreateParams));
    }
    auto* self = reinterpret_cast<monitor_window*>(GetWindowLongPtrW(window, GWLP_USERDATA));
    return self ? self->handle(window, message, wparam, lparam) : DefWindowProcW(window, message, wparam, lparam);
  }

  LRESULT handle(HWND window, UINT message, WPARAM wparam, LPARAM lparam)
  {
    switch (message) {
      case WM_CREATE:
        button = CreateWindowW(L"BUTTON", L"Start test TX", WS_CHILD | WS_VISIBLE | WS_DISABLED | WS_TABSTOP,
                               0, 0, 0, 0, window, reinterpret_cast<HMENU>(tx_button_id), nullptr, nullptr);
        slider = CreateWindowW(TRACKBAR_CLASSW, L"TX gain", WS_CHILD | WS_VISIBLE | WS_DISABLED | WS_TABSTOP | TBS_NOTICKS,
                               0, 0, 0, 0, window, nullptr, nullptr, nullptr);
        if (!button || !slider || !SetTimer(window, 1, 125, nullptr)) {
          return -1;
        }
        SendMessageW(button, WM_SETFONT, reinterpret_cast<WPARAM>(GetStockObject(DEFAULT_GUI_FONT)), TRUE);
        return 0;
      case WM_SIZE:
        MoveWindow(button, main_padding, 38, 104, 30, TRUE);
        MoveWindow(slider, 245, 40, std::min(400, std::max(100, static_cast<int>(LOWORD(lparam)) - 265)), 25, TRUE);
        InvalidateRect(window, nullptr, FALSE);
        return 0;
      case WM_GETMINMAXINFO: {
        auto* info = reinterpret_cast<MINMAXINFO*>(lparam);
        info->ptMinTrackSize = {575, 340};
        return 0;
      }
      case WM_TIMER:
        refresh(window);
        return 0;
      case WM_COMMAND:
        if (LOWORD(wparam) == tx_button_id && reading.ready) {
          radio.transmit(!radio.tx_requested());
          SetWindowTextW(button, radio.tx_requested() ? L"Stop test TX" : L"Start test TX");
          reference_update = steady_clock::now() + milliseconds(350);
        }
        return 0;
      case WM_HSCROLL:
        if (reinterpret_cast<HWND>(lparam) == slider) {
          radio.set_gain(static_cast<int>(SendMessageW(slider, TBM_GETPOS, 0, 0)));
        }
        return 0;
      case WM_PAINT:
        paint(window);
        return 0;
      case WM_DESTROY:
        radio.transmit(false);
        KillTimer(window, 1);
        PostQuitMessage(0);
        return 0;
      default:
        return DefWindowProcW(window, message, wparam, lparam);
    }
  }

  void refresh(HWND window)
  {
    const bool ready_before = reading.ready;
    reading = radio.read();
    if (reading.ready != ready_before) {
      EnableWindow(button, reading.ready);
      EnableWindow(slider, reading.ready);
      SendMessageW(slider, TBM_SETRANGEMAX, TRUE, reading.max_gain_db);
      SendMessageW(slider, TBM_SETPOS, TRUE, radio.requested_gain());
    }
    if (reading.ready && reading.rx_samples != 0 && !radio.tx_requested() && !reading.transmitting &&
        steady_clock::now() >= reference_update) {
      reference_rms = has_reference ? 0.8f * reference_rms + 0.2f * reading.rms_dbfs : reading.rms_dbfs;
      has_reference = true;
    }
    RECT client;
    GetClientRect(window, &client);
    RECT top{0, 0, client.right, 34};
    RECT gain{125, 38, 245, 68};
    RECT plot{0, 72, client.right, client.bottom};
    InvalidateRect(window, &top, FALSE);
    InvalidateRect(window, &gain, FALSE);
    InvalidateRect(window, &plot, FALSE);
  }

  void draw_spectrum(HDC dc, RECT client) const
  {
    const RECT plot{62, 146, client.right - main_padding, client.bottom - 44};
    if (plot.right <= plot.left || plot.bottom <= plot.top) {
      return;
    }
    SetDCPenColor(dc, RGB(211, 221, 229));
    const auto old_pen = SelectObject(dc, GetStockObject(DC_PEN));
    const int height = plot.bottom - plot.top;
    const int width = plot.right - plot.left;
    // At 512 points with a Hann window, white noise in one bin is about 25 dB below wideband RMS.
    constexpr int span_db = 50;
    const int top_db = static_cast<int>(std::ceil(reference_rms / 10.0f)) * 10 + 10;
    std::array<wchar_t, 32> label;
    for (int offset = 0; offset <= span_db; offset += 10) {
      const int y = plot.top + offset * height / span_db;
      MoveToEx(dc, plot.left, y, nullptr);
      LineTo(dc, plot.right, y);
      const auto length = std::swprintf(label.data(), label.size(), L"%d", top_db - offset);
      TextOutW(dc, 28, y - 7, label.data(), length);
    }
    for (int tick = 0; tick <= 4; ++tick) {
      const int x = plot.left + tick * (width - 1) / 4;
      MoveToEx(dc, x, plot.top, nullptr);
      LineTo(dc, x, plot.bottom);
      const double mhz = radio.frequency_mhz() + (tick - 2) * rate_hz / 4.0e6;
      const auto length = std::swprintf(label.data(), label.size(), L"%.3f", mhz);
      TextOutW(dc, x - (tick == 4 ? 54 : 18), plot.bottom + 5, label.data(), length);
    }
    TextOutW(dc, main_padding, plot.top - 20, L"dBFS / bin", 10);
    TextOutW(dc, plot.left, plot.bottom + 21, L"Frequency (MHz)", 15);

    std::array<POINT, fft_size> points;
    for (size_t i = 0; i != points.size(); ++i) {
      const float offset = std::max(0.0f, std::min(static_cast<float>(span_db), top_db - reading.spectrum[i]));
      points[i].x = plot.left + static_cast<LONG>(i * (width - 1) / (points.size() - 1));
      points[i].y = plot.top + static_cast<LONG>(offset * height / span_db);
    }
    if (reading.rx_samples != 0) {
      SetDCPenColor(dc, RGB(0, 107, 158));
      Polyline(dc, points.data(), static_cast<int>(points.size()));
    }
    SelectObject(dc, old_pen);
  }

  void paint(HWND window) const
  {
    PAINTSTRUCT paint_info;
    const HDC screen = BeginPaint(window, &paint_info);
    RECT client;
    GetClientRect(window, &client);
    FillRect(screen, &paint_info.rcPaint, GetSysColorBrush(COLOR_WINDOW));
    SetBkMode(screen, TRANSPARENT);
    SelectObject(screen, GetStockObject(DEFAULT_GUI_FONT));

    std::array<wchar_t, 256> line;
    int length = std::swprintf(line.data(), line.size(), L"%.3f MHz   |   TX RF A (TX/RX)   |   RX RF B (RX2)", radio.frequency_mhz());
    TextOutW(screen, main_padding, main_padding, line.data(), length);
    length = std::swprintf(line.data(), line.size(), L"TX gain   %d dB", radio.requested_gain());
    TextOutW(screen, 133, 47, line.data(), length);
    if (reading.rx_samples != 0 && reading.ready) {
      const wchar_t* tx_state = reading.transmitting ? L"Test TX active" : radio.tx_requested() ? L"Test TX starting" : L"TX off";
      length = std::swprintf(line.data(), line.size(),
                             L"%ls   |   RX RMS %.1f dBFS   |   Peak %.1f dBFS", tx_state, reading.rms_dbfs, reading.peak_dbfs);
      TextOutW(screen, main_padding, 82, line.data(), length);
      if (has_reference) {
        length = std::swprintf(line.data(), line.size(),
                               L"RX baseline %.1f dBFS   |   Change %+.1f dB   |   Stream errors RX %llu / TX %llu",
                               reference_rms, reading.rms_dbfs - reference_rms,
                               static_cast<unsigned long long>(reading.rx_errors),
                               static_cast<unsigned long long>(reading.tx_errors));
        TextOutW(screen, main_padding, 103, line.data(), length);
      }
    } else {
      RECT status{main_padding, 79, client.right - main_padding, 122};
      DrawTextA(screen, reading.status.c_str(), -1, &status, DT_LEFT | DT_WORDBREAK);
    }
    draw_spectrum(screen, client);
    EndPaint(window, &paint_info);
  }

  rf_monitor& radio;
  radio_reading reading;
  steady_clock::time_point reference_update{};
  float reference_rms = -60.0f;
  bool has_reference = false;
  HWND button = nullptr;
  HWND slider = nullptr;
};

} // namespace

int run_rf_monitor(int argc, char** argv)
{
  const bool check = std::strcmp(argv[1], "--rf-monitor-check") == 0;
  if ((check && argc != 6) || (!check && (argc < 3 || argc > 4))) {
    std::fputs("Usage: srsenb --rf-monitor <LTE-5MHz.cf32> [center-MHz]\n"
               "       srsenb --rf-monitor-check <LTE-5MHz.cf32> <center-MHz> <TX-gain-dB> <rx-output.cf32>\n", stderr);
    return 2;
  }

  char* end = nullptr;
  const double center = argc >= 4 ? std::strtod(argv[3], &end) : 881.5;
  if ((end && *end != '\0') || !(center >= 70 && center <= 6000)) {
    std::fputs("Use a center frequency from 70 to 6000 MHz\n", stderr);
    return 2;
  }
  int gain = 20;
  if (check) {
    const long requested = std::strtol(argv[4], &end, 10);
    if (end == argv[4] || *end != '\0' || requested < 0 || requested > 100) {
      std::fputs("TX gain must be a nonnegative integer in dB\n", stderr);
      return 2;
    }
    gain = static_cast<int>(requested);
  }

  rf_monitor monitor(argv[2], center, check ? argv[5] : nullptr);
  return check ? measure(monitor, gain) : monitor_window(monitor).run();
}

} // namespace srsenb
