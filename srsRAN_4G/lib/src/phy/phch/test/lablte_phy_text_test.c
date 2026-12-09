// SPDX-FileCopyrightText: Copyright (C) 2013-2026 Software Radio Systems Limited
// SPDX-License-Identifier: AGPL-3.0-or-later
// Adapted from pdsch_test.c for a fixed, in-memory transport block.

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "srsran/srsran.h"

static const uint8_t test_text[] = {0xd0, 0xa2, 0xd0, 0xb5, 0xd1, 0x81, 0xd1, 0x82};

int main(int argc, char** argv)
{
  FILE* errors = stderr;
  if (argc == 2 && strcmp(argv[1], "--log") == 0) {
    if (!freopen("phy-text.log", "w", stdout)) {
      fprintf(stderr, "Could not open phy-text.log.\n");
      return EXIT_FAILURE;
    }
    errors = stdout;
  } else if (argc != 1) {
    fprintf(stderr, "Usage: lablte_phy_text_test [--log]\n");
    return EXIT_FAILURE;
  }

  puts("[V05] BUILD=LABLTE_PHY_TEXT_MEMORY_01");
  puts("[MODE] NO_RF / NO_UHD / MEMORY_ONLY / NOT_CMAS");

  int                     result = EXIT_FAILURE;
  const srsran_cell_t     cell   = {50, 1, 0, SRSRAN_CP_NORM, SRSRAN_PHICH_NORM, SRSRAN_PHICH_R_1_6, SRSRAN_FDD};
  srsran_dl_sf_cfg_t      sf     = {.tti = 1, .cfi = 1};
  srsran_dci_dl_t         dci    = {.rnti = 1234, .format = SRSRAN_DCI_FORMAT1A};
  srsran_pdsch_cfg_t      cfg    = {.rnti = dci.rnti, .power_scale = true};
  srsran_pdsch_t          tx     = {0};
  srsran_pdsch_t          rx     = {0};
  srsran_softbuffer_tx_t  tx_soft = {0};
  srsran_softbuffer_rx_t  rx_soft = {0};
  srsran_chest_dl_res_t   channel = {0};
  srsran_pdsch_res_t      received[SRSRAN_MAX_CODEWORDS] = {0};
  uint8_t*               payload[SRSRAN_MAX_CODEWORDS] = {0};
  cf_t*                  symbols[SRSRAN_MAX_PORTS] = {0};

  dci.type0_alloc.rbg_bitmask = 0xffffffff;
  dci.tb[0].mcs_idx = 10;
  dci.tb[1].rv = 1;

  if (srsran_ra_dl_dci_to_grant(&cell, &sf, SRSRAN_TM1, false, &dci, &cfg.grant) != SRSRAN_SUCCESS ||
      !cfg.grant.tb[0].enabled || cfg.grant.nof_tb != 1 ||
      cfg.grant.tb[0].tbs / 8 < (int)sizeof(test_text)) {
    fprintf(errors, "Could not prepare the test transport block.\n");
    goto cleanup;
  }
  const size_t payload_size = cfg.grant.tb[0].tbs / 8;
  // The decoder keeps the 24-bit transport block CRC after the payload.
  const size_t block_size = payload_size + 3;
  payload[0] = srsran_vec_u8_malloc(block_size);
  received[0].payload = srsran_vec_u8_malloc(block_size);
  symbols[0] = srsran_vec_cf_malloc(SRSRAN_NOF_RE(cell));
  if (!payload[0] || !received[0].payload || !symbols[0]) {
    fprintf(errors, "Could not allocate the loopback buffers.\n");
    goto cleanup;
  }
  memset(symbols[0], 0, SRSRAN_NOF_RE(cell) * sizeof(*symbols[0]));
  for (size_t i = 0; i < payload_size; ++i) {
    payload[0][i] = (uint8_t)(i + 1);
  }
  memcpy(payload[0], test_text, sizeof(test_text));

  if (srsran_chest_dl_res_init(&channel, cell.nof_prb) != SRSRAN_SUCCESS ||
      srsran_softbuffer_tx_init(&tx_soft, cell.nof_prb) != SRSRAN_SUCCESS ||
      srsran_softbuffer_rx_init(&rx_soft, cell.nof_prb) != SRSRAN_SUCCESS ||
      srsran_pdsch_init_enb(&tx, cell.nof_prb) != SRSRAN_SUCCESS ||
      srsran_pdsch_set_cell(&tx, cell) != SRSRAN_SUCCESS ||
      srsran_pdsch_init_ue(&rx, cell.nof_prb, 1) != SRSRAN_SUCCESS ||
      srsran_pdsch_set_cell(&rx, cell) != SRSRAN_SUCCESS) {
    fprintf(errors, "Could not initialise the PDSCH loopback.\n");
    goto cleanup;
  }

  srsran_chest_dl_res_set_identity(&channel);
  cfg.softbuffers.tx[0] = &tx_soft;
  if (srsran_pdsch_encode(&tx, &sf, &cfg, payload, symbols) != SRSRAN_SUCCESS) {
    fprintf(errors, "PDSCH encoding failed.\n");
    goto cleanup;
  }
  printf("ENCODED %zu bytes\n", payload_size);

  srsran_softbuffer_rx_reset_tbs(&rx_soft, cfg.grant.tb[0].tbs);
  cfg.softbuffers.rx[0] = &rx_soft;
  if (srsran_pdsch_decode(&rx, &sf, &cfg, &channel, symbols, received) != SRSRAN_SUCCESS ||
      !received[0].crc || memcmp(payload[0], received[0].payload, payload_size) != 0) {
    fprintf(errors, "PDSCH decode, CRC or payload check failed.\n");
    goto cleanup;
  }
  puts("DECODED OK");
  printf("[PHY-TEXT] RX_UTF8_HEX=");
  for (size_t i = 0; i < sizeof(test_text); ++i) {
    printf("%02x", (unsigned)received[0].payload[i]);
  }
  puts("\n[PHY-TEXT] CRC AND PAYLOAD PASS");
  result = EXIT_SUCCESS;

cleanup:
  srsran_pdsch_free(&tx);
  srsran_pdsch_free(&rx);
  srsran_softbuffer_tx_free(&tx_soft);
  srsran_softbuffer_rx_free(&rx_soft);
  srsran_chest_dl_res_free(&channel);
  free(symbols[0]);
  free(received[0].payload);
  free(payload[0]);
  return result;
}
