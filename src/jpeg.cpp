#include "jpeg.hpp"
#include "common.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <cstring>

namespace stego {

namespace {

uint16_t read_u16_be(const uint8_t* p) {
    return (static_cast<uint16_t>(p[0]) << 8) | static_cast<uint16_t>(p[1]);
}

void write_u16_be(std::vector<uint8_t>& buf, uint16_t v) {
    buf.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
    buf.push_back(static_cast<uint8_t>(v & 0xFF));
}

struct HuffTable {
    bool valid = false;
    std::array<int, 17> mincode{};
    std::array<int, 17> maxcode{};
    std::array<int, 17> valptr{};
    std::vector<uint8_t> huffval;

    void build(const std::array<uint8_t, 16>& bits, const std::vector<uint8_t>& vals) {
        huffval = vals;
        std::array<int, 257> huffsize{};
        std::array<int, 257> huffcode{};
        int p = 0;
        for (int l = 1; l <= 16; ++l) {
            for (int i = 0; i < bits[l - 1]; ++i) {
                if (p < 256) huffsize[p++] = l;
            }
        }
        huffsize[p] = 0;
        int code = 0;
        int si = huffsize[0];
        p = 0;
        while (huffsize[p] != 0) {
            while (huffsize[p] == si) {
                huffcode[p++] = code;
                code++;
            }
            code <<= 1;
            si++;
        }

        p = 0;
        for (int l = 1; l <= 16; ++l) {
            if (bits[l - 1] != 0) {
                valptr[l] = p;
                mincode[l] = huffcode[p];
                p += bits[l - 1] - 1;
                maxcode[l] = huffcode[p];
                p++;
            } else {
                maxcode[l] = -1;
                mincode[l] = 0;
                valptr[l] = 0;
            }
        }
        valid = true;
    }
};

struct BitReader {
    const std::vector<uint8_t>& data;
    std::size_t pos = 0;
    uint32_t bit_buf = 0;
    int bit_cnt = 0;
    bool hit_marker = false;
    uint8_t marker_found = 0;

    bool next_byte(uint8_t& b) {
        while (pos < data.size()) {
            uint8_t c = data[pos++];
            if (c != 0xFF) {
                b = c;
                return true;
            }
            while (pos < data.size() && data[pos] == 0xFF) {
                pos++;
            }
            if (pos >= data.size()) return false;
            uint8_t m = data[pos++];
            if (m == 0x00) {
                b = 0xFF;
                return true;
            }
            // Любой маркер (RSTm или EOI/следующий скан)
            hit_marker = true;
            marker_found = m;
            return false;
        }
        return false;
    }

    bool read_bit(int& bit) {
        if (bit_cnt == 0) {
            uint8_t b = 0;
            if (!next_byte(b)) return false;
            bit_buf = b;
            bit_cnt = 8;
        }
        bit_cnt--;
        bit = static_cast<int>((bit_buf >> bit_cnt) & 1u);
        return true;
    }

    bool read_bits(int n, int& val) {
        val = 0;
        for (int i = 0; i < n; ++i) {
            int b = 0;
            if (!read_bit(b)) return false;
            val = (val << 1) | b;
        }
        return true;
    }

    void reset_for_rst() {
        bit_buf = 0;
        bit_cnt = 0;
        hit_marker = false;
        marker_found = 0;
    }
};

bool decode_huff(BitReader& br, const HuffTable& ht, uint8_t& sym) {
    if (!ht.valid) return false;
    int code = 0;
    for (int l = 1; l <= 16; ++l) {
        int b = 0;
        if (!br.read_bit(b)) return false;
        code = (code << 1) | b;
        if (ht.maxcode[l] >= 0 && code <= ht.maxcode[l]) {
            int idx = ht.valptr[l] + (code - ht.mincode[l]);
            if (idx < 0 || static_cast<std::size_t>(idx) >= ht.huffval.size()) return false;
            sym = ht.huffval[static_cast<std::size_t>(idx)];
            return true;
        }
    }
    return false;
}

int receive_extend(int v, int s) {
    if (s == 0) return 0;
    int vt = 1 << (s - 1);
    if (v < vt) {
        return v - (1 << s) + 1;
    }
    return v;
}

// Стандартная таблица квантования яркости ITU-T.81 (Annex K)
constexpr std::array<int, 64> STD_LUM_QT = {
    16, 11, 10, 16,  24,  40,  51,  61,
    12, 12, 14, 19,  26,  58,  60,  55,
    14, 13, 16, 24,  40,  57,  69,  56,
    14, 17, 22, 29,  51,  87,  80,  62,
    18, 22, 37, 56,  68, 109, 103,  77,
    24, 35, 55, 64,  81, 104, 113,  92,
    49, 64, 78, 87, 103, 121, 120, 101,
    72, 92, 95, 98, 112, 100, 103,  99
};

constexpr std::array<int, 64> ZIGZAG = {
     0,  1,  8, 16,  9,  2,  3, 10,
    17, 24, 32, 25, 18, 11,  4,  5,
    12, 19, 26, 33, 40, 48, 41, 34,
    27, 20, 13,  6,  7, 14, 21, 28,
    35, 42, 49, 56, 57, 50, 43, 36,
    29, 22, 15, 23, 30, 37, 44, 51,
    58, 59, 52, 45, 38, 31, 39, 46,
    53, 60, 61, 54, 47, 55, 62, 63
};

constexpr std::array<uint8_t, 16> STD_DC_LUM_BITS = {
    0, 1, 5, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0
};
const std::vector<uint8_t> STD_DC_LUM_VALS = {
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11
};

constexpr std::array<uint8_t, 16> STD_AC_LUM_BITS = {
    0, 2, 1, 3, 3, 2, 4, 3, 5, 5, 4, 4, 0, 0, 1, 125
};
const std::vector<uint8_t> STD_AC_LUM_VALS = {
    0x01, 0x02, 0x03, 0x00, 0x04, 0x11, 0x05, 0x12,
    0x21, 0x31, 0x41, 0x06, 0x13, 0x51, 0x61, 0x07,
    0x22, 0x71, 0x14, 0x32, 0x81, 0x91, 0xA1, 0x08,
    0x23, 0x42, 0xB1, 0xC1, 0x15, 0x52, 0xD1, 0xF0,
    0x24, 0x33, 0x62, 0x72, 0x82, 0x09, 0x0A, 0x16,
    0x17, 0x18, 0x19, 0x1A, 0x25, 0x26, 0x27, 0x28,
    0x29, 0x2A, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39,
    0x3A, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49,
    0x4A, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59,
    0x5A, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69,
    0x6A, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79,
    0x7A, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89,
    0x8A, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98,
    0x99, 0x9A, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7,
    0xA8, 0xA9, 0xAA, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6,
    0xB7, 0xB8, 0xB9, 0xBA, 0xC2, 0xC3, 0xC4, 0xC5,
    0xC6, 0xC7, 0xC8, 0xC9, 0xCA, 0xD2, 0xD3, 0xD4,
    0xD5, 0xD6, 0xD7, 0xD8, 0xD9, 0xDA, 0xE1, 0xE2,
    0xE3, 0xE4, 0xE5, 0xE6, 0xE7, 0xE8, 0xE9, 0xEA,
    0xF1, 0xF2, 0xF3, 0xF4, 0xF5, 0xF6, 0xF7, 0xF8,
    0xF9, 0xFA
};

struct HuffEncodeEntry {
    uint16_t code = 0;
    uint8_t len = 0;
};

std::array<HuffEncodeEntry, 256> build_encode_table(const std::array<uint8_t, 16>& bits,
                                                    const std::vector<uint8_t>& vals) {
    std::array<HuffEncodeEntry, 256> tbl{};
    std::size_t idx = 0;
    uint16_t code = 0;
    for (int l = 1; l <= 16; ++l) {
        for (int i = 0; i < bits[l - 1]; ++i) {
            uint8_t sym = vals[idx++];
            tbl[sym] = {code, static_cast<uint8_t>(l)};
            code++;
        }
        code <<= 1;
    }
    return tbl;
}

struct BitWriter {
    std::vector<uint8_t>& out;
    uint32_t bit_buf = 0;
    int bit_cnt = 0;

    void write_bits(uint32_t val, int len) {
        for (int i = len - 1; i >= 0; --i) {
            bit_buf = (bit_buf << 1) | ((val >> i) & 1u);
            bit_cnt++;
            if (bit_cnt == 8) {
                uint8_t byte = static_cast<uint8_t>(bit_buf & 0xFF);
                out.push_back(byte);
                if (byte == 0xFF) out.push_back(0x00); // byte stuffing
                bit_buf = 0;
                bit_cnt = 0;
            }
        }
    }

    void flush() {
        if (bit_cnt > 0) {
            uint8_t byte = static_cast<uint8_t>((bit_buf << (8 - bit_cnt)) | ((1u << (8 - bit_cnt)) - 1u));
            out.push_back(byte);
            if (byte == 0xFF) out.push_back(0x00);
            bit_buf = 0;
            bit_cnt = 0;
        }
    }
};

int bit_category(int val) {
    int a = std::abs(val);
    int cat = 0;
    while (a > 0) {
        cat++;
        a >>= 1;
    }
    return cat;
}

uint32_t encode_val_bits(int val, int cat) {
    if (val >= 0) return static_cast<uint32_t>(val);
    return static_cast<uint32_t>(val + (1 << cat) - 1);
}

} // namespace

bool load_jpeg(const std::string& path, JpegInfo& out, std::string& err) {
    out = JpegInfo{};
    if (!read_file_bytes(path, out.raw_file, err)) {
        return false;
    }
    out.file_size = out.raw_file.size();
    if (out.file_size < 4 || out.raw_file[0] != 0xFF || out.raw_file[1] != 0xD8) {
        err = "Файл не является JPEG (отсутствует маркер SOI FF D8)";
        return false;
    }

    struct ComponentInfo {
        uint8_t id = 0;
        int h = 1;
        int v = 1;
        int qt_id = 0;
    };

    std::vector<ComponentInfo> comps;
    std::array<HuffTable, 4> dc_tables;
    std::array<HuffTable, 4> ac_tables;
    std::array<std::array<int, 64>, 4> q_tables{};
    std::array<bool, 4> q_valid{};
    int restart_interval = 0;
    int max_h = 1;
    int max_v = 1;

    std::size_t pos = 2;
    const auto& d = out.raw_file;

    while (pos < d.size()) {
        // Поиск следующего маркера
        while (pos < d.size() && d[pos] != 0xFF) {
            pos++;
        }
        while (pos < d.size() && d[pos] == 0xFF) {
            pos++;
        }
        if (pos >= d.size()) break;

        uint8_t marker = d[pos++];
        if (marker == 0xD9) { // EOI
            out.eoi_end_offset = pos;
            break;
        }
        if (marker == 0x00 || (marker >= 0xD0 && marker <= 0xD7)) {
            continue;
        }
        if (pos + 2 > d.size()) break;
        uint16_t seg_len = read_u16_be(d.data() + pos);
        if (seg_len < 2 || pos + seg_len > d.size()) break;
        std::size_t payload_pos = pos + 2;
        std::size_t payload_len = seg_len - 2;

        if (marker >= 0xE0 && marker <= 0xEF) {
            int app_idx = marker - 0xE0;
            std::string preview = extract_printable_preview(
                std::vector<uint8_t>(d.begin() + static_cast<std::ptrdiff_t>(payload_pos),
                                     d.begin() + static_cast<std::ptrdiff_t>(payload_pos + std::min<std::size_t>(payload_len, 48))),
                32);
            out.metadata_notes.push_back(
                "APP" + std::to_string(app_idx) + " (" + std::to_string(payload_len) + " Б): " + preview);
        } else if (marker == 0xFE) {
            std::string comment(reinterpret_cast<const char*>(d.data() + payload_pos),
                                std::min<std::size_t>(payload_len, 120));
            out.metadata_notes.push_back("COM комментарий (" + std::to_string(payload_len) + " Б): " + comment);
        } else if (marker == 0xDB) {
            std::size_t qp = payload_pos;
            std::size_t qend = payload_pos + payload_len;
            while (qp < qend) {
                uint8_t pq_tq = d[qp++];
                int pq = (pq_tq >> 4) & 0xF;
                int tq = pq_tq & 0xF;
                std::size_t elem_sz = (pq == 0) ? 1 : 2;
                if (qp + 64 * elem_sz > qend) break;
                if (tq < 4) {
                    for (int z = 0; z < 64; ++z) {
                        int val = (pq == 0) ? d[qp + z] : read_u16_be(d.data() + qp + z * 2);
                        q_tables[tq][ZIGZAG[z]] = std::max(1, val);
                    }
                    q_valid[tq] = true;
                }
                qp += 64 * elem_sz;
            }
        } else if (marker == 0xDD && payload_len >= 2) {
            restart_interval = read_u16_be(d.data() + payload_pos);
        } else if (marker == 0xC0 || marker == 0xC2) {
            if (marker == 0xC0) out.is_baseline = true;
            if (marker == 0xC2) out.is_progressive = true;
            if (payload_len >= 6) {
                out.height = read_u16_be(d.data() + payload_pos + 1);
                out.width = read_u16_be(d.data() + payload_pos + 3);
                uint8_t nc = d[payload_pos + 5];
                comps.clear();
                max_h = 1;
                max_v = 1;
                if (payload_len >= static_cast<std::size_t>(6 + nc * 3)) {
                    for (int i = 0; i < nc; ++i) {
                        uint8_t cid = d[payload_pos + 6 + i * 3];
                        uint8_t hv = d[payload_pos + 6 + i * 3 + 1];
                        int qt_id = d[payload_pos + 6 + i * 3 + 2] & 0xF;
                        int h = std::max(1, (hv >> 4) & 0xF);
                        int v = std::max(1, hv & 0xF);
                        max_h = std::max(max_h, h);
                        max_v = std::max(max_v, v);
                        comps.push_back({cid, h, v, qt_id});
                    }
                }
            }
        } else if (marker == 0xC4) {
            std::size_t hp = payload_pos;
            std::size_t hend = payload_pos + payload_len;
            while (hp + 17 <= hend) {
                uint8_t info = d[hp++];
                int tc = (info >> 4) & 0xF;
                int th = info & 0xF;
                std::array<uint8_t, 16> bits{};
                int sum = 0;
                for (int i = 0; i < 16; ++i) {
                    bits[i] = d[hp++];
                    sum += bits[i];
                }
                if (hp + static_cast<std::size_t>(sum) > hend) break;
                std::vector<uint8_t> vals(d.begin() + static_cast<std::ptrdiff_t>(hp),
                                          d.begin() + static_cast<std::ptrdiff_t>(hp + sum));
                hp += static_cast<std::size_t>(sum);
                if (th < 4) {
                    if (tc == 0) dc_tables[th].build(bits, vals);
                    else if (tc == 1) ac_tables[th].build(bits, vals);
                }
            }
        } else if (marker == 0xDA && out.is_baseline && !comps.empty() && !out.dct_decoded) {
            uint8_t ns = d[payload_pos];
            struct ScanComp {
                int comp_idx = 0;
                int td = 0;
                int ta = 0;
            };
            std::vector<ScanComp> scan_comps;
            if (payload_len >= static_cast<std::size_t>(1 + ns * 2 + 3)) {
                for (int i = 0; i < ns; ++i) {
                    uint8_t cs = d[payload_pos + 1 + i * 2];
                    uint8_t tdta = d[payload_pos + 1 + i * 2 + 1];
                    int cidx = 0;
                    for (std::size_t k = 0; k < comps.size(); ++k) {
                        if (comps[k].id == cs) {
                            cidx = static_cast<int>(k);
                            break;
                        }
                    }
                    scan_comps.push_back({cidx, (tdta >> 4) & 0xF, tdta & 0xF});
                }

                std::size_t entropy_start = pos + seg_len;
                BitReader br{d, entropy_start};
                std::vector<int> prev_dc(comps.size(), 0);

                int mcu_cols = (out.width + max_h * 8 - 1) / (max_h * 8);
                int mcu_rows = (out.height + max_v * 8 - 1) / (max_v * 8);
                if (ns == 1) {
                    mcu_cols = (out.width + 7) / 8;
                    mcu_rows = (out.height + 7) / 8;
                }
                int total_mcus = mcu_cols * mcu_rows;
                bool ok = true;

                if (!comps.empty() && comps[0].qt_id < 4 && q_valid[comps[0].qt_id]) {
                    out.lum_qt = q_tables[comps[0].qt_id];
                    out.has_lum_qt = true;
                }
                int y_h = (ns == 1) ? 1 : comps[0].h;
                int y_v = (ns == 1) ? 1 : comps[0].v;
                out.y_blocks_w = mcu_cols * y_h;
                out.y_blocks_h = mcu_rows * y_v;
                out.y_blocks.assign(static_cast<std::size_t>(out.y_blocks_w * out.y_blocks_h), {});

                for (int mcu = 0; mcu < total_mcus && ok; ++mcu) {
                    int mcu_x = mcu % mcu_cols;
                    int mcu_y = mcu / mcu_cols;
                    if (restart_interval > 0 && mcu > 0 && (mcu % restart_interval == 0)) {
                        if (!br.hit_marker) {
                            // Пропускаем байты до RSTm
                            while (br.pos < d.size()) {
                                if (d[br.pos] == 0xFF && br.pos + 1 < d.size() &&
                                    d[br.pos + 1] >= 0xD0 && d[br.pos + 1] <= 0xD7) {
                                    br.pos += 2;
                                    break;
                                }
                                br.pos++;
                            }
                        }
                        br.reset_for_rst();
                        std::fill(prev_dc.begin(), prev_dc.end(), 0);
                    }

                    for (const auto& sc : scan_comps) {
                        int repeat = (ns == 1) ? 1 : (comps[sc.comp_idx].h * comps[sc.comp_idx].v);
                        for (int blk = 0; blk < repeat; ++blk) {
                            if (sc.td >= 4 || sc.ta >= 4) {
                                ok = false;
                                break;
                            }
                            uint8_t dc_sym = 0;
                            if (!decode_huff(br, dc_tables[sc.td], dc_sym)) {
                                ok = false;
                                break;
                            }
                            int dc_bits = 0;
                            if (dc_sym > 0 && !br.read_bits(dc_sym, dc_bits)) {
                                ok = false;
                                break;
                            }
                            prev_dc[sc.comp_idx] += receive_extend(dc_bits, dc_sym);

                            std::array<int16_t, 64> block{};
                            block[0] = static_cast<int16_t>(prev_dc[sc.comp_idx]);
                            int k = 1;
                            while (k < 64) {
                                uint8_t rs = 0;
                                if (!decode_huff(br, ac_tables[sc.ta], rs)) {
                                    ok = false;
                                    break;
                                }
                                if (rs == 0x00) {
                                    break; // EOB
                                }
                                if (rs == 0xF0) {
                                    k += 16;
                                    continue;
                                }
                                int run = (rs >> 4) & 0xF;
                                int sz = rs & 0xF;
                                k += run;
                                if (k >= 64) {
                                    ok = false;
                                    break;
                                }
                                int ac_bits = 0;
                                if (!br.read_bits(sz, ac_bits)) {
                                    ok = false;
                                    break;
                                }
                                block[k] = static_cast<int16_t>(receive_extend(ac_bits, sz));
                                k++;
                            }
                            if (!ok) break;
                            if (sc.comp_idx == 0) {
                                int bx = mcu_x * y_h + (blk % y_h);
                                int by = mcu_y * y_v + (blk / y_h);
                                if (bx < out.y_blocks_w && by < out.y_blocks_h) {
                                    out.y_blocks[static_cast<std::size_t>(by) * out.y_blocks_w + bx] = block;
                                }
                            }
                            for (int i = 1; i < 64; ++i) {
                                out.ac_coeffs.push_back(block[i]);
                            }
                        }
                        if (!ok) break;
                    }
                }

                out.dct_decoded = !out.ac_coeffs.empty();
                // Позиционируемся к концу энтропийного потока
                pos = (br.pos >= 2 && br.hit_marker) ? (br.pos - 2) : br.pos;
                continue;
            }
        }

        pos += seg_len;
    }

    // Если EOI не встретился в основном цикле, ищем последний FF D9
    if (out.eoi_end_offset == 0) {
        for (std::size_t i = d.size(); i >= 2; --i) {
            if (d[i - 2] == 0xFF && d[i - 1] == 0xD9) {
                out.eoi_end_offset = i;
                break;
            }
        }
    }

    if (out.eoi_end_offset > 0 && out.eoi_end_offset < out.file_size) {
        out.trailing_data.assign(
            d.begin() + static_cast<std::ptrdiff_t>(out.eoi_end_offset),
            d.end());
    }

    return true;
}

std::vector<int16_t> compute_calibrated_y_ac(const JpegInfo& jpg) {
    std::vector<int16_t> cal_ac;
    if (!jpg.has_lum_qt || jpg.y_blocks_w < 2 || jpg.y_blocks_h < 2 || jpg.y_blocks.empty()) {
        return cal_ac;
    }

    int bw = jpg.y_blocks_w;
    int bh = jpg.y_blocks_h;
    int img_w = bw * 8;
    int img_h = bh * 8;

    constexpr double PI = 3.14159265358979323846;
    std::array<std::array<double, 8>, 8> cos_tbl{};
    for (int u = 0; u < 8; ++u) {
        for (int x = 0; x < 8; ++x) {
            cos_tbl[u][x] = std::cos(((2.0 * x + 1.0) * u * PI) / 16.0);
        }
    }

    // 1. Обратное квантование и IDCT для восстановления яркости Y
    std::vector<double> spatial(static_cast<std::size_t>(img_w) * static_cast<std::size_t>(img_h), 0.0);
    for (int by = 0; by < bh; ++by) {
        for (int bx = 0; bx < bw; ++bx) {
            const auto& blk = jpg.y_blocks[static_cast<std::size_t>(by) * bw + bx];
            std::array<double, 64> deq{};
            for (int z = 0; z < 64; ++z) {
                int idx = ZIGZAG[z];
                deq[idx] = static_cast<double>(blk[z]) * static_cast<double>(jpg.lum_qt[idx]);
            }
            for (int y = 0; y < 8; ++y) {
                for (int x = 0; x < 8; ++x) {
                    double sum = 0.0;
                    for (int v = 0; v < 8; ++v) {
                        double cv = (v == 0) ? (1.0 / std::sqrt(2.0)) : 1.0;
                        for (int u = 0; u < 8; ++u) {
                            double cu = (u == 0) ? (1.0 / std::sqrt(2.0)) : 1.0;
                            sum += cu * cv * deq[v * 8 + u] * cos_tbl[u][x] * cos_tbl[v][y];
                        }
                    }
                    double val = std::clamp(0.25 * sum + 128.0, 0.0, 255.0) - 128.0;
                    spatial[static_cast<std::size_t>(by * 8 + y) * img_w + (bx * 8 + x)] = val;
                }
            }
        }
    }

    // 2. Сдвиг на (4, 4) пикселя (разрушает сетку 8x8 и восстанавливает чистую статистику)
    int cbw = bw - 1;
    int cbh = bh - 1;
    cal_ac.reserve(static_cast<std::size_t>(cbw) * cbh * 63);
    for (int by = 0; by < cbh; ++by) {
        for (int bx = 0; bx < cbw; ++bx) {
            std::array<int16_t, 64> qzig{};
            for (int v = 0; v < 8; ++v) {
                for (int u = 0; u < 8; ++u) {
                    if (u == 0 && v == 0) continue;
                    double sum = 0.0;
                    for (int y = 0; y < 8; ++y) {
                        for (int x = 0; x < 8; ++x) {
                            double px = spatial[static_cast<std::size_t>(by * 8 + 4 + y) * img_w +
                                                (bx * 8 + 4 + x)];
                            sum += px * cos_tbl[u][x] * cos_tbl[v][y];
                        }
                    }
                    double cu = (u == 0) ? (1.0 / std::sqrt(2.0)) : 1.0;
                    double cv = (v == 0) ? (1.0 / std::sqrt(2.0)) : 1.0;
                    double dct = 0.25 * cu * cv * sum;
                    int idx = v * 8 + u;
                    int q = static_cast<int>(std::lround(dct / static_cast<double>(jpg.lum_qt[idx])));
                    for (int z = 0; z < 64; ++z) {
                        if (ZIGZAG[z] == idx) {
                            qzig[z] = static_cast<int16_t>(q);
                            break;
                        }
                    }
                }
            }
            for (int z = 1; z < 64; ++z) {
                cal_ac.push_back(qzig[z]);
            }
        }
    }
    return cal_ac;
}

bool generate_test_jpeg(const std::string& path,
                        int width,
                        int height,
                        JpegEmbedMode mode,
                        const std::string& secret,
                        std::string& err) {
    int w = std::max(64, (width + 7) & ~7);
    int h = std::max(64, (height + 7) & ~7);

    // Генерация реалистичного изображения яркости (градиент + текстура + плавные волны)
    std::vector<double> img(static_cast<std::size_t>(w) * static_cast<std::size_t>(h));
    uint32_t seed = 0x13579BDFu;
    auto next_noise = [&seed]() -> double {
        seed = seed * 1664525u + 1013904223u;
        return static_cast<double>((seed >> 16) & 0xFF) / 255.0 - 0.5;
    };

    for (int y = 0; y < h; ++y) {
        for (int x = 0; x < w; ++x) {
            double fx = static_cast<double>(x);
            double fy = static_cast<double>(y);
            double val = 128.0 + 48.0 * std::sin(fx * 0.08) * std::cos(fy * 0.07)
                               + 28.0 * std::sin((fx + fy) * 0.19)
                               + 14.0 * std::cos((fx - fy) * 0.37)
                               + 18.0 * next_noise();
            img[static_cast<std::size_t>(y) * w + x] = std::clamp(val, 0.0, 255.0) - 128.0;
        }
    }

    // Предрасчёт косинусов для 8x8 DCT
    constexpr double PI = 3.14159265358979323846;
    std::array<std::array<double, 8>, 8> cos_tbl{};
    for (int u = 0; u < 8; ++u) {
        for (int x = 0; x < 8; ++x) {
            cos_tbl[u][x] = std::cos(((2.0 * x + 1.0) * u * PI) / 16.0);
        }
    }

    std::vector<std::array<int, 64>> blocks;
    int bx_cnt = w / 8;
    int by_cnt = h / 8;
    blocks.reserve(static_cast<std::size_t>(bx_cnt * by_cnt));

    for (int by = 0; by < by_cnt; ++by) {
        for (int bx = 0; bx < bx_cnt; ++bx) {
            std::array<int, 64> qzig{};
            for (int v = 0; v < 8; ++v) {
                for (int u = 0; u < 8; ++u) {
                    double sum = 0.0;
                    for (int y = 0; y < 8; ++y) {
                        for (int x = 0; x < 8; ++x) {
                            double px = img[static_cast<std::size_t>(by * 8 + y) * w + (bx * 8 + x)];
                            sum += px * cos_tbl[u][x] * cos_tbl[v][y];
                        }
                    }
                    double cu = (u == 0) ? (1.0 / std::sqrt(2.0)) : 1.0;
                    double cv = (v == 0) ? (1.0 / std::sqrt(2.0)) : 1.0;
                    double dct = 0.25 * cu * cv * sum;
                    int idx = v * 8 + u;
                    int q = static_cast<int>(std::lround(dct / static_cast<double>(STD_LUM_QT[idx])));
                    // Ищем позицию idx в зигзаге
                    for (int z = 0; z < 64; ++z) {
                        if (ZIGZAG[z] == idx) {
                            qzig[z] = q;
                            break;
                        }
                    }
                }
            }
            blocks.push_back(qzig);
        }
    }

    // Поток бит секрета + сбалансированные псевдослучайные данные (имитация сжатого/шифрованного потока в JSteg/F5)
    std::vector<int> msg_bits;
    if (!secret.empty() && mode != JpegEmbedMode::CLEAN) {
        for (uint8_t ch : secret) {
            for (int b = 7; b >= 0; --b) {
                msg_bits.push_back((ch >> b) & 1);
            }
        }
        std::size_t target_bits = (mode == JpegEmbedMode::JSTEG) ? 2600 : 4500;
        uint32_t prng = 0xCAFEBABEu;
        while (msg_bits.size() < target_bits) {
            prng = prng * 1664525u + 1013904223u;
            msg_bits.push_back(static_cast<int>((prng >> 31) & 1u));
        }
    }

    if (mode == JpegEmbedMode::JSTEG && !msg_bits.empty()) {
        std::size_t bit_idx = 0;
        for (auto& blk : blocks) {
            for (int k = 1; k < 64 && bit_idx < msg_bits.size(); ++k) {
                int c = blk[k];
                if (c == 0 || c == 1 || c == -1) continue;
                int bit = msg_bits[bit_idx++];
                if (c > 0) {
                    blk[k] = (c & ~1) | bit;
                } else {
                    int a = std::abs(c);
                    blk[k] = -((a & ~1) | bit);
                }
            }
        }
    } else if (mode == JpegEmbedMode::F5 && !msg_bits.empty()) {
        std::size_t bit_idx = 0;
        for (auto& blk : blocks) {
            for (int k = 1; k < 64 && bit_idx < msg_bits.size(); ++k) {
                int c = blk[k];
                if (c == 0) continue;
                int bit = msg_bits[bit_idx];
                int lsb = std::abs(c) & 1;
                if (lsb != bit) {
                    // Shrinkage в F5: уменьшение абсолютного значения на 1
                    if (c > 0) blk[k] = c - 1;
                    else blk[k] = c + 1;
                    if (blk[k] == 0) {
                        // Shrinkage до 0: повторяем этот же бит на следующем коэффициенте
                        continue;
                    }
                }
                bit_idx++;
            }
        }
    }

    // Сборка файла Baseline JPEG
    std::vector<uint8_t> jpeg;
    jpeg.reserve(32768);
    // SOI
    jpeg.push_back(0xFF);
    jpeg.push_back(0xD8);
    // APP0 JFIF
    jpeg.push_back(0xFF);
    jpeg.push_back(0xE0);
    write_u16_be(jpeg, 16);
    jpeg.insert(jpeg.end(), {'J', 'F', 'I', 'F', 0x00, 1, 1, 0, 0, 1, 0, 1, 0, 0});
    // DQT
    jpeg.push_back(0xFF);
    jpeg.push_back(0xDB);
    write_u16_be(jpeg, 67);
    jpeg.push_back(0x00);
    for (int z = 0; z < 64; ++z) {
        jpeg.push_back(static_cast<uint8_t>(STD_LUM_QT[ZIGZAG[z]]));
    }
    // SOF0 (1 компонент яркости)
    jpeg.push_back(0xFF);
    jpeg.push_back(0xC0);
    write_u16_be(jpeg, 11);
    jpeg.push_back(8);
    write_u16_be(jpeg, static_cast<uint16_t>(h));
    write_u16_be(jpeg, static_cast<uint16_t>(w));
    jpeg.push_back(1);
    jpeg.push_back(1);
    jpeg.push_back(0x11);
    jpeg.push_back(0);
    // DHT DC
    jpeg.push_back(0xFF);
    jpeg.push_back(0xC4);
    write_u16_be(jpeg, static_cast<uint16_t>(2 + 1 + 16 + STD_DC_LUM_VALS.size()));
    jpeg.push_back(0x00);
    jpeg.insert(jpeg.end(), STD_DC_LUM_BITS.begin(), STD_DC_LUM_BITS.end());
    jpeg.insert(jpeg.end(), STD_DC_LUM_VALS.begin(), STD_DC_LUM_VALS.end());
    // DHT AC
    jpeg.push_back(0xFF);
    jpeg.push_back(0xC4);
    write_u16_be(jpeg, static_cast<uint16_t>(2 + 1 + 16 + STD_AC_LUM_VALS.size()));
    jpeg.push_back(0x10);
    jpeg.insert(jpeg.end(), STD_AC_LUM_BITS.begin(), STD_AC_LUM_BITS.end());
    jpeg.insert(jpeg.end(), STD_AC_LUM_VALS.begin(), STD_AC_LUM_VALS.end());
    // SOS
    jpeg.push_back(0xFF);
    jpeg.push_back(0xDA);
    write_u16_be(jpeg, 8);
    jpeg.push_back(1);
    jpeg.push_back(1);
    jpeg.push_back(0x00);
    jpeg.push_back(0);
    jpeg.push_back(63);
    jpeg.push_back(0);

    auto dc_enc = build_encode_table(STD_DC_LUM_BITS, STD_DC_LUM_VALS);
    auto ac_enc = build_encode_table(STD_AC_LUM_BITS, STD_AC_LUM_VALS);
    BitWriter bw{jpeg};

    int prev_dc = 0;
    for (const auto& blk : blocks) {
        int diff = blk[0] - prev_dc;
        prev_dc = blk[0];
        int dc_cat = bit_category(diff);
        bw.write_bits(dc_enc[dc_cat].code, dc_enc[dc_cat].len);
        if (dc_cat > 0) {
            bw.write_bits(encode_val_bits(diff, dc_cat), dc_cat);
        }

        int last_nz = 63;
        while (last_nz >= 1 && blk[last_nz] == 0) {
            last_nz--;
        }

        int zero_run = 0;
        for (int k = 1; k <= last_nz; ++k) {
            if (blk[k] == 0) {
                zero_run++;
            } else {
                while (zero_run >= 16) {
                    bw.write_bits(ac_enc[0xF0].code, ac_enc[0xF0].len);
                    zero_run -= 16;
                }
                int cat = bit_category(blk[k]);
                uint8_t sym = static_cast<uint8_t>((zero_run << 4) | cat);
                bw.write_bits(ac_enc[sym].code, ac_enc[sym].len);
                bw.write_bits(encode_val_bits(blk[k], cat), cat);
                zero_run = 0;
            }
        }
        if (last_nz < 63) {
            bw.write_bits(ac_enc[0x00].code, ac_enc[0x00].len); // EOB
        }
    }
    bw.flush();

    // EOI
    jpeg.push_back(0xFF);
    jpeg.push_back(0xD9);

    return write_file_bytes(path, jpeg, err);
}

} // namespace stego
