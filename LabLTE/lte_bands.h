#pragma once

#include <array>

namespace lablte {

struct LteBand {
    unsigned number;
    unsigned first_earfcn;
    unsigned channels;  // 100 kHz raster. The upper band edge is low + channels.
    unsigned dl_low;
    unsigned ul_low;
    unsigned bandwidths;
};

inline constexpr unsigned bw_1_4 = 1u << 0;
inline constexpr unsigned bw_3   = 1u << 1;
inline constexpr unsigned bw_5   = 1u << 2;
inline constexpr unsigned bw_10  = 1u << 3;
inline constexpr unsigned bw_15  = 1u << 4;
inline constexpr unsigned bw_20  = 1u << 5;

// Paired bands that the current eNB can signal in the SIB1 band indicator.
// Frequencies and EARFCNs follow 3GPP TS 36.104 tables 5.5-1 and 5.7.3-1.
// Bandwidth masks follow 3GPP TS 36.101 table 5.6.1-1.
inline constexpr std::array<LteBand, 28> lte_bands{{
    { 1,    0, 600, 21100, 19200,                 bw_5 | bw_10 | bw_15 | bw_20},
    { 2,  600, 600, 19300, 18500, bw_1_4 | bw_3 | bw_5 | bw_10 | bw_15 | bw_20},
    { 3, 1200, 750, 18050, 17100, bw_1_4 | bw_3 | bw_5 | bw_10 | bw_15 | bw_20},
    { 4, 1950, 450, 21100, 17100, bw_1_4 | bw_3 | bw_5 | bw_10 | bw_15 | bw_20},
    { 5, 2400, 250,  8690,  8240, bw_1_4 | bw_3 | bw_5 | bw_10},
    { 6, 2650, 100,  8750,  8300,                 bw_5 | bw_10},
    { 7, 2750, 700, 26200, 25000,                 bw_5 | bw_10 | bw_15 | bw_20},
    { 8, 3450, 350,  9250,  8800, bw_1_4 | bw_3 | bw_5 | bw_10},
    { 9, 3800, 350, 18449, 17499,                 bw_5 | bw_10 | bw_15 | bw_20},
    {10, 4150, 600, 21100, 17100,                 bw_5 | bw_10 | bw_15 | bw_20},
    {11, 4750, 200, 14759, 14279,                 bw_5 | bw_10},
    {12, 5010, 170,  7290,  6990, bw_1_4 | bw_3 | bw_5 | bw_10},
    {13, 5180, 100,  7460,  7770,                 bw_5 | bw_10},
    {14, 5280, 100,  7580,  7880,                 bw_5 | bw_10},
    {17, 5730, 120,  7340,  7040,                 bw_5 | bw_10},
    {18, 5850, 150,  8600,  8150,                 bw_5 | bw_10 | bw_15},
    {19, 6000, 150,  8750,  8300,                 bw_5 | bw_10 | bw_15},
    {20, 6150, 300,  7910,  8320,                 bw_5 | bw_10 | bw_15 | bw_20},
    {21, 6450, 150, 14959, 14479,                 bw_5 | bw_10 | bw_15},
    {22, 6600, 800, 35100, 34100,                 bw_5 | bw_10 | bw_15 | bw_20},
    {23, 7500, 200, 21800, 20000, bw_1_4 | bw_3 | bw_5 | bw_10 | bw_15 | bw_20},
    {24, 7700, 340, 15250, 16265,                 bw_5 | bw_10},
    {25, 8040, 650, 19300, 18500, bw_1_4 | bw_3 | bw_5 | bw_10 | bw_15 | bw_20},
    {26, 8690, 350,  8590,  8140, bw_1_4 | bw_3 | bw_5 | bw_10 | bw_15},
    {27, 9040, 170,  8520,  8070, bw_1_4 | bw_3 | bw_5 | bw_10},
    {28, 9210, 450,  7580,  7030,          bw_3 | bw_5 | bw_10 | bw_15 | bw_20},
    {30, 9770, 100, 23500, 23050,                 bw_5 | bw_10},
    {31, 9870,  50,  4625,  4525, bw_1_4 | bw_3 | bw_5}
}};

inline const LteBand* lte_band_for_earfcn(unsigned earfcn)
{
    for (const auto& band : lte_bands) {
        if (earfcn >= band.first_earfcn && earfcn - band.first_earfcn < band.channels) return &band;
    }
    return nullptr;
}

} // namespace lablte
