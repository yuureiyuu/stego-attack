#include "attacks.hpp"
#include "bmp.hpp"
#include "jpeg.hpp"
#include "wav.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstring>
#include <map>
#include <random>

namespace stego {

namespace {

inline int f1(int x) { return x ^ 1; }
inline int fm1(int x) { return ((x + 1) ^ 1) - 1; }

inline int smoothness4(int a, int b, int c, int d) {
    return std::abs(b - a) + std::abs(c - b) + std::abs(d - c);
}

double rs_channel_estimate(const std::vector<uint8_t>& rgb, int channel_idx) {
    std::size_t total_pixels = rgb.size() / 3;
    if (total_pixels < 16) return 0.0;

    std::size_t rm = 0, sm = 0, r_m = 0, s_m = 0;
    std::size_t rm1 = 0, sm1 = 0, r_m1 = 0, s_m1 = 0;
    std::size_t groups = 0;

    for (std::size_t i = 0; i + 3 < total_pixels; i += 4) {
        int g0 = rgb[(i + 0) * 3 + channel_idx];
        int g1 = rgb[(i + 1) * 3 + channel_idx];
        int g2 = rgb[(i + 2) * 3 + channel_idx];
        int g3 = rgb[(i + 3) * 3 + channel_idx];

        int fg = smoothness4(g0, g1, g2, g3);
        int fp = smoothness4(g0, f1(g1), f1(g2), g3);
        int fm = smoothness4(g0, fm1(g1), fm1(g2), g3);

        if (fp > fg) rm++;
        else if (fp < fg) sm++;
        if (fm > fg) r_m++;
        else if (fm < fg) s_m++;

        int q0 = f1(g0), q1 = f1(g1), q2 = f1(g2), q3 = f1(g3);
        int fq = smoothness4(q0, q1, q2, q3);
        int fqp = smoothness4(q0, f1(q1), f1(q2), q3);
        int fqm = smoothness4(q0, fm1(q1), fm1(q2), q3);

        if (fqp > fq) rm1++;
        else if (fqp < fq) sm1++;
        if (fqm > fq) r_m1++;
        else if (fqm < fq) s_m1++;

        groups++;
    }

    if (groups == 0) return 0.0;
    double dg = static_cast<double>(groups);
    double d0 = static_cast<double>(static_cast<std::ptrdiff_t>(rm) - static_cast<std::ptrdiff_t>(sm)) / dg;
    double d1 = static_cast<double>(static_cast<std::ptrdiff_t>(rm1) - static_cast<std::ptrdiff_t>(sm1)) / dg;
    double dm0 = static_cast<double>(static_cast<std::ptrdiff_t>(r_m) - static_cast<std::ptrdiff_t>(s_m)) / dg;
    double dm1 = static_cast<double>(static_cast<std::ptrdiff_t>(r_m1) - static_cast<std::ptrdiff_t>(s_m1)) / dg;

    double a = 2.0 * (d1 + d0);
    double b = dm0 - dm1 - d1 - 3.0 * d0;
    double c = d0 - dm0;

    double x = 0.0;
    if (std::abs(a) < 1e-12) {
        if (std::abs(b) < 1e-12) return 0.0;
        x = -c / b;
    } else {
        double disc = b * b - 4.0 * a * c;
        if (disc < 0.0) return 0.0;
        double sq = std::sqrt(disc);
        double r1 = (-b + sq) / (2.0 * a);
        double r2 = (-b - sq) / (2.0 * a);
        x = (std::abs(r1) < std::abs(r2)) ? r1 : r2;
    }

    if (std::abs(x - 0.5) < 1e-9) return 1.0;
    double p = x / (x - 0.5);
    return std::clamp(p, 0.0, 1.0);
}

double spa_channel_estimate(const std::vector<uint8_t>& rgb, int width, int height, int channel_idx) {
    if (width < 2 || height < 1) return 0.0;
    std::size_t w = 0, x = 0, y = 0, z = 0;

    for (int row = 0; row < height; ++row) {
        std::size_t row_base = static_cast<std::size_t>(row) * static_cast<std::size_t>(width);
        for (int col = 0; col + 1 < width; ++col) {
            uint8_t u = rgb[(row_base + col) * 3 + channel_idx];
            uint8_t v = rgb[(row_base + col + 1) * 3 + channel_idx];
            if (u == v) z++;
            if ((u ^ v) == 1) w++;
            if ((v & 1u) == 0) {
                if (u < v) x++;
                else if (u > v) y++;
            } else {
                if (u > v) x++;
                else if (u < v) y++;
            }
        }
    }

    std::size_t p_tot = x + y + z;
    if (p_tot == 0) return 0.0;

    double a = 0.5 * static_cast<double>(w + z);
    double b = 2.0 * static_cast<double>(x) - static_cast<double>(p_tot);
    double c = static_cast<double>(y) - static_cast<double>(x);

    double est = 0.0;
    if (std::abs(a) < 1e-12) {
        if (std::abs(b) > 1e-12) est = -c / b;
    } else {
        double disc = b * b - 4.0 * a * c;
        if (disc < 0.0) return 0.0;
        double sq = std::sqrt(disc);
        double r1 = (-b + sq) / (2.0 * a);
        double r2 = (-b - sq) / (2.0 * a);
        if (r1 >= 0.0 && r1 <= 1.0 && r2 >= 0.0 && r2 <= 1.0) {
            est = std::min(r1, r2);
        } else if (r1 >= 0.0 && r1 <= 1.0) {
            est = r1;
        } else if (r2 >= 0.0 && r2 <= 1.0) {
            est = r2;
        } else {
            est = (std::abs(r1) < std::abs(r2)) ? r1 : r2;
        }
    }
    return std::clamp(est, 0.0, 1.0);
}

std::vector<uint8_t> extract_lsb_bits_from_bytes(const std::vector<uint8_t>& src, std::size_t max_out_bytes) {
    std::size_t possible = src.size() / 8;
    std::size_t n = std::min(possible, max_out_bytes);
    std::vector<uint8_t> out(n, 0);
    for (std::size_t i = 0; i < n; ++i) {
        uint8_t byte = 0;
        for (int b = 0; b < 8; ++b) {
            byte = static_cast<uint8_t>((byte << 1) | (src[i * 8 + b] & 1u));
        }
        out[i] = byte;
    }
    return out;
}

std::vector<uint8_t> extract_lsb_bits_from_wav(const std::vector<int16_t>& samples, std::size_t max_out_bytes) {
    std::size_t possible = samples.size() / 8;
    std::size_t n = std::min(possible, max_out_bytes);
    std::vector<uint8_t> out(n, 0);
    for (std::size_t i = 0; i < n; ++i) {
        uint8_t byte = 0;
        for (int b = 0; b < 8; ++b) {
            uint16_t u = static_cast<uint16_t>(samples[i * 8 + b]);
            byte = static_cast<uint8_t>((byte << 1) | (u & 1u));
        }
        out[i] = byte;
    }
    return out;
}

std::string detect_container_format(const std::vector<uint8_t>& head) {
    if (head.size() >= 2 && head[0] == 'B' && head[1] == 'M') return "BMP";
    if (head.size() >= 2 && head[0] == 0xFF && head[1] == 0xD8) return "JPEG";
    if (head.size() >= 12 && std::memcmp(head.data(), "RIFF", 4) == 0 &&
        std::memcmp(head.data() + 8, "WAVE", 4) == 0) {
        return "WAV";
    }
    return "UNKNOWN";
}

void analyze_bmp_report(const BmpImage& bmp, AnalysisReport& report) {
    report.format = "BMP (" + std::to_string(bmp.width) + "x" +
                    std::to_string(bmp.height) + ", " + std::to_string(bmp.bpp) + "-bit)";
    report.structural.file_size = bmp.file_size;
    report.structural.expected_size = bmp.expected_size;
    report.structural.trailing_bytes = bmp.trailing_data.size();
    report.structural.trailing_data = bmp.trailing_data;
    if (!bmp.trailing_data.empty()) {
        report.structural.signatures = scan_signatures(bmp.trailing_data);
        report.structural.metadata_notes.push_back(
            "Обнаружены данные за границей пиксельного массива BMP (" +
            std::to_string(bmp.trailing_data.size()) + " Б).");
    }

    // 1. Chi-Square (Westfeld-Pfitzmann)
    report.chi2 = run_byte_chi2(bmp.rgb, 10);

    // 2. RS-Steganalysis (Fridrich)
    report.rs.valid = true;
    report.rs.r_est = rs_channel_estimate(bmp.rgb, 0);
    report.rs.g_est = rs_channel_estimate(bmp.rgb, 1);
    report.rs.b_est = rs_channel_estimate(bmp.rgb, 2);
    report.rs.avg_est = (report.rs.r_est + report.rs.g_est + report.rs.b_est) / 3.0;

    // 3. SPA (Dumitrescu)
    report.spa.valid = true;
    report.spa.r_est = spa_channel_estimate(bmp.rgb, bmp.width, bmp.height, 0);
    report.spa.g_est = spa_channel_estimate(bmp.rgb, bmp.width, bmp.height, 1);
    report.spa.b_est = spa_channel_estimate(bmp.rgb, bmp.width, bmp.height, 2);
    report.spa.avg_est = (report.spa.r_est + report.spa.g_est + report.spa.b_est) / 3.0;

    // 4. Извлечение LSB-потока и поиск сигнатур
    report.lsb_extract.raw_bytes = extract_lsb_bits_from_bytes(bmp.rgb, 8192);
    report.lsb_extract.lsb_entropy = shannon_entropy(report.lsb_extract.raw_bytes);
    report.lsb_extract.printable_preview = extract_printable_preview(report.lsb_extract.raw_bytes, 140);
    report.lsb_extract.signatures = scan_signatures(report.lsb_extract.raw_bytes);

    // Итоговая классификация
    bool eof_hit = report.structural.trailing_bytes > 0;
    bool chi_hit = report.chi2.valid && (report.chi2.p_value >= 0.85 || report.chi2.estimated_fill_ratio >= 0.20);
    bool spa_hit = report.spa.avg_est >= 0.12;
    bool rs_hit = report.rs.avg_est >= 0.15;
    bool sig_hit = !report.lsb_extract.signatures.empty();

    if (eof_hit) {
        report.verdict = Verdict::STEGO_DETECTED;
        report.suspected_software = "EOF Append / File Binder (скрытый хвост за пределами BMP)";
        report.summary = "Найдены дописанные байты в конце BMP-файла.";
    } else if (sig_hit && (chi_hit || spa_hit || rs_hit)) {
        report.verdict = Verdict::STEGO_DETECTED;
        report.suspected_software = "Последовательное LSB-встраивание (Stegano, OpenStego LSB, SilentEye)";
        report.summary = "В LSB-плоскости обнаружены осмысленные данные/сигнатуры и статистические аномалии.";
    } else if (chi_hit && (spa_hit || rs_hit)) {
        report.verdict = Verdict::STEGO_DETECTED;
        report.suspected_software = "OpenStego (LSB/RandomLSB), Stegano, S-Tools, Hide4PGP";
        report.summary = "Тест Хи-квадрат и структурные атаки (SPA/RS) подтверждают LSB-модификацию.";
    } else if (spa_hit && rs_hit) {
        report.verdict = Verdict::STEGO_DETECTED;
        report.suspected_software = "OpenStego RandomLSB / S-Tools (псевдослучайный разброс LSB)";
        report.summary = "RS и SPA выявили равномерно распределённое заполнение LSB без последовательного выравнивания.";
    } else if (chi_hit || spa_hit || report.rs.avg_est >= 0.22 || sig_hit) {
        report.verdict = Verdict::SUSPICIOUS;
        report.suspected_software = "Возможен LSB-стегоконтейнер с малым заполнением или пересохранённое сжатое изображение";
        report.summary = "Обнаружен один индикатор аномалии; рекомендуется визуальная LSB-проверка.";
    } else {
        report.verdict = Verdict::CLEAN;
        report.suspected_software = "Не обнаружено";
        report.summary = "Статистика пар значений (PoV), RS и SPA соответствуют чистому контейнеру.";
    }
}

void analyze_jpeg_report(const JpegInfo& jpg, AnalysisReport& report) {
    report.format = "JPEG (" + std::to_string(jpg.width) + "x" + std::to_string(jpg.height) +
                    (jpg.is_progressive ? ", Progressive" : (jpg.is_baseline ? ", Baseline" : "")) + ")";
    report.structural.file_size = jpg.file_size;
    report.structural.expected_size = jpg.eoi_end_offset;
    report.structural.trailing_bytes = jpg.trailing_data.size();
    report.structural.trailing_data = jpg.trailing_data;
    report.structural.metadata_notes = jpg.metadata_notes;
    if (!jpg.trailing_data.empty()) {
        report.structural.signatures = scan_signatures(jpg.trailing_data);
    }

    report.jpeg_dct.decoded = jpg.dct_decoded;
    report.jpeg_dct.is_progressive = jpg.is_progressive;
    report.jpeg_dct.width = jpg.width;
    report.jpeg_dct.height = jpg.height;
    report.jpeg_dct.total_ac_coeffs = jpg.ac_coeffs.size();

    if (jpg.dct_decoded && !jpg.ac_coeffs.empty()) {
        std::map<int, std::size_t> hist;
        std::size_t nz = 0;
        std::size_t zeros = 0;
        for (int16_t c : jpg.ac_coeffs) {
            if (c == 0) zeros++;
            else nz++;
            if (c >= -60 && c <= 60) {
                hist[c]++;
            }
        }
        report.jpeg_dct.nonzero_ac_coeffs = nz;

        for (int v = -6; v <= 6; ++v) {
            report.jpeg_dct.histogram.emplace_back(v, hist[v]);
        }

        // JSteg Chi-Square по парам (2k, 2k+1) и (-2k, -2k-1) при k >= 1 (с проверкой префиксов)
        auto eval_jsteg_prefix = [&](std::size_t limit) -> std::tuple<double, int, double> {
            std::map<int, std::size_t> ph;
            for (std::size_t i = 0; i < limit; ++i) {
                int16_t c = jpg.ac_coeffs[i];
                if (c >= -60 && c <= 60) ph[c]++;
            }
            double c2 = 0.0;
            int df = 0;
            for (int k = 1; k <= 25; ++k) {
                std::size_t cp0 = ph[2 * k], cp1 = ph[2 * k + 1];
                if (cp0 + cp1 >= 6) {
                    double d = static_cast<double>(cp0) - static_cast<double>(cp1);
                    c2 += (d * d) / static_cast<double>(cp0 + cp1);
                    df++;
                }
                std::size_t cn0 = ph[-2 * k], cn1 = ph[-2 * k - 1];
                if (cn0 + cn1 >= 6) {
                    double d = static_cast<double>(cn0) - static_cast<double>(cn1);
                    c2 += (d * d) / static_cast<double>(cn0 + cn1);
                    df++;
                }
            }
            double pv = (df > 0) ? chi2_p_value(c2, df) : 0.0;
            return {c2, df, pv};
        };

        double max_pref_p = 0.0;
        for (int pct = 10; pct <= 100; pct += 10) {
            std::size_t lim = (jpg.ac_coeffs.size() * static_cast<std::size_t>(pct)) / 100;
            auto [c2, df, pv] = eval_jsteg_prefix(lim);
            if (df >= 4) max_pref_p = std::max(max_pref_p, pv);
            if (pct == 100) {
                report.jpeg_dct.jsteg_chi2 = c2;
                report.jpeg_dct.jsteg_df = df;
                report.jpeg_dct.jsteg_pvalue = pv;
            }
        }
        report.jpeg_dct.jsteg_max_prefix_p = max_pref_p;

        // Индикаторы F5 + Калибровка Фридрих (IDCT -> сдвиг 4x4 px -> FDCT)
        double h1 = static_cast<double>(hist[1] + hist[-1]);
        double h2 = static_cast<double>(hist[2] + hist[-2]);
        report.jpeg_dct.f5_zero_ratio = static_cast<double>(zeros) / static_cast<double>(jpg.ac_coeffs.size());
        report.jpeg_dct.f5_one_to_two_ratio = h1 / std::max(1.0, h2);

        auto cal_ac = compute_calibrated_y_ac(jpg);
        if (!cal_ac.empty() && !jpg.y_blocks.empty()) {
            std::size_t y_h1 = 0, y_nz = 0;
            for (const auto& blk : jpg.y_blocks) {
                for (int k = 1; k < 64; ++k) {
                    if (blk[k] != 0) y_nz++;
                    if (blk[k] == 1 || blk[k] == -1) y_h1++;
                }
            }
            std::size_t cal_h1 = 0, cal_nz = 0;
            for (int16_t c : cal_ac) {
                if (c != 0) cal_nz++;
                if (c == 1 || c == -1) cal_h1++;
            }
            double y_blk_cnt = static_cast<double>(jpg.y_blocks.size());
            double cal_blk_cnt = static_cast<double>(cal_ac.size()) / 63.0;
            double obs_h1_per_blk = static_cast<double>(y_h1) / std::max(1.0, y_blk_cnt);
            double cal_h1_per_blk = static_cast<double>(cal_h1) / std::max(1.0, cal_blk_cnt);
            double obs_nz_per_blk = static_cast<double>(y_nz) / std::max(1.0, y_blk_cnt);
            double cal_nz_per_blk = static_cast<double>(cal_nz) / std::max(1.0, cal_blk_cnt);

            report.jpeg_dct.f5_cal_beta1 = obs_h1_per_blk / std::max(0.01, cal_h1_per_blk);
            report.jpeg_dct.f5_cal_nz_ratio = obs_nz_per_blk / std::max(0.01, cal_nz_per_blk);
        }

        report.jpeg_dct.note = "Декодировано квантованных AC-коэффициентов: " + std::to_string(jpg.ac_coeffs.size()) +
                               " (ненулевых: " + std::to_string(nz) + ").";
    } else if (jpg.is_progressive) {
        report.jpeg_dct.note = "Progressive JPEG (SOF2): выполнен структурный анализ маркеров и EOF (декодирование AC-коэффициентов доступно для Baseline SOF0).";
    } else {
        report.jpeg_dct.note = "Не удалось извлечь DCT-поток; выполнен анализ структуры и маркеров.";
    }

    bool eof_hit = report.structural.trailing_bytes > 0;
    bool jsteg_hit = report.jpeg_dct.decoded && report.jpeg_dct.jsteg_df >= 4 &&
                     (report.jpeg_dct.jsteg_pvalue >= 0.50 || report.jpeg_dct.jsteg_max_prefix_p >= 0.50);
    bool monotonic_tail = !report.jpeg_dct.decoded || (report.jpeg_dct.f5_one_to_two_ratio >= 0.90);
    bool f5_hit = report.jpeg_dct.decoded && !jsteg_hit && monotonic_tail &&
                  (report.jpeg_dct.f5_cal_beta1 <= 0.86 && report.jpeg_dct.f5_cal_nz_ratio <= 0.88);
    bool f5_susp = report.jpeg_dct.decoded && !jsteg_hit && !f5_hit && monotonic_tail &&
                   (report.jpeg_dct.f5_cal_beta1 <= 0.84 || report.jpeg_dct.f5_cal_nz_ratio <= 0.86);

    if (eof_hit) {
        report.verdict = Verdict::STEGO_DETECTED;
        report.suspected_software = "EOF Append / StegHide-подобная приклейка данных после EOI (FF D9)";
        report.summary = "После маркера конца JPEG (FF D9) обнаружены скрытые данные (" +
                         std::to_string(report.structural.trailing_bytes) + " Б).";
    } else if (jsteg_hit) {
        report.verdict = Verdict::STEGO_DETECTED;
        report.suspected_software = "JSteg (выравнивание пар квантованных AC DCT-коэффициентов)";
        report.summary = "Хи-квадрат тест в DCT-области выявил характерное для JSteg выравнивание пар (2k, 2k+1).";
    } else if (f5_hit) {
        report.verdict = Verdict::STEGO_DETECTED;
        report.suspected_software = "F5 (калибровочная атака Фридрих: аномалия shrinkage |AC|=1 -> 0)";
        report.summary = "Калибровка JPEG выявила заметную потерю ненулевых коэффициентов и +-1 из-за shrinkage в F5.";
    } else if (f5_susp) {
        report.verdict = Verdict::SUSPICIOUS;
        report.suspected_software = "Возможен F5 / OutGuess (небольшое отклонение калибровки DCT)";
        report.summary = "Калибровка показала умеренное отклонение статистики AC-коэффициентов.";
    } else {
        report.verdict = Verdict::CLEAN;
        report.suspected_software = "Не обнаружено";
        report.summary = "Маркеры JPEG, EOI и статистика квантованных DCT-коэффициентов в пределах нормы.";
    }
}

void analyze_wav_report(const WavAudio& wav, AnalysisReport& report) {
    report.format = "WAV PCM (" + std::to_string(wav.sample_rate) + " Hz, " +
                    std::to_string(wav.channels) + " ch, " +
                    std::to_string(wav.bits_per_sample) + "-bit)";
    report.structural.file_size = wav.file_size;
    report.structural.expected_size = wav.expected_size;
    report.structural.trailing_bytes = wav.trailing_data.size();
    report.structural.trailing_data = wav.trailing_data;
    if (!wav.trailing_data.empty()) {
        report.structural.signatures = scan_signatures(wav.trailing_data);
    }

    // Проверка младших байтов 16-битных сэмплов на выравнивание пар (2k, 2k+1)
    std::vector<uint8_t> low_bytes;
    low_bytes.reserve(wav.samples.size());
    for (int16_t s : wav.samples) {
        low_bytes.push_back(static_cast<uint8_t>(static_cast<uint16_t>(s) & 0xFFu));
    }

    report.chi2 = run_byte_chi2(low_bytes, 10);
    report.lsb_extract.raw_bytes = extract_lsb_bits_from_wav(wav.samples, 8192);
    report.lsb_extract.lsb_entropy = shannon_entropy(report.lsb_extract.raw_bytes);
    report.lsb_extract.printable_preview = extract_printable_preview(report.lsb_extract.raw_bytes, 140);
    report.lsb_extract.signatures = scan_signatures(report.lsb_extract.raw_bytes);

    bool eof_hit = report.structural.trailing_bytes > 0;
    bool chi_hit = report.chi2.valid && (report.chi2.p_value >= 0.90 || report.chi2.estimated_fill_ratio >= 0.35);
    bool sig_hit = !report.lsb_extract.signatures.empty();

    if (eof_hit) {
        report.verdict = Verdict::STEGO_DETECTED;
        report.suspected_software = "WAV EOF Append (данные за границами RIFF)";
        report.summary = "Обнаружены данные за концом RIFF/WAVE контейнера.";
    } else if (sig_hit || chi_hit) {
        report.verdict = (sig_hit && chi_hit) ? Verdict::STEGO_DETECTED : Verdict::SUSPICIOUS;
        if (sig_hit) report.verdict = Verdict::STEGO_DETECTED;
        report.suspected_software = "DeepSound / SilentEye Audio / Hide4PGP (PCM LSB)";
        report.summary = sig_hit
            ? "В младших битах PCM-сэмплов обнаружены сигнатуры или читаемый текст."
            : "Тест Хи-квадрат выявил выравнивание пар значений в младшем байте PCM.";
    } else {
        report.verdict = Verdict::CLEAN;
        report.suspected_software = "Не обнаружено";
        report.summary = "Аномалий PCM LSB и RIFF-структуры не выявлено.";
    }
}

} // namespace

bool analyze_file(const std::string& path, AnalysisReport& report, std::string& err) {
    report = AnalysisReport{};
    report.file_path = path;

    std::vector<uint8_t> raw;
    if (!read_file_bytes(path, raw, err)) {
        return false;
    }

    std::string fmt = detect_container_format(raw);
    if (fmt == "BMP") {
        BmpImage bmp;
        if (!load_bmp(path, bmp, err)) return false;
        analyze_bmp_report(bmp, report);
        return true;
    }
    if (fmt == "JPEG") {
        JpegInfo jpg;
        if (!load_jpeg(path, jpg, err)) return false;
        analyze_jpeg_report(jpg, report);
        return true;
    }
    if (fmt == "WAV") {
        WavAudio wav;
        if (!load_wav(path, wav, err)) return false;
        analyze_wav_report(wav, report);
        return true;
    }

    // Неизвестный формат: базовый поиск сигнатур и статистика
    report.format = "UNKNOWN (сырой бинарный файл)";
    report.structural.file_size = raw.size();
    report.structural.expected_size = raw.size();
    report.structural.signatures = scan_signatures(raw);
    report.chi2 = run_byte_chi2(raw, 20);
    report.verdict = report.structural.signatures.empty() ? Verdict::CLEAN : Verdict::SUSPICIOUS;
    report.suspected_software = "Неизвестный контейнер";
    report.summary = "Формат не распознан как BMP/JPEG/WAV; выполнен сигнатурный и статистический скан.";
    return true;
}

bool generate_lsb_visual_bmp(const std::string& in_bmp,
                               const std::string& out_bmp,
                               int bit_plane,
                               std::string& err) {
    BmpImage bmp;
    if (!load_bmp(in_bmp, bmp, err)) return false;
    int plane = std::clamp(bit_plane, 0, 7);
    std::vector<uint8_t> vis(bmp.rgb.size());
    for (std::size_t i = 0; i < bmp.rgb.size(); ++i) {
        uint8_t bit = (bmp.rgb[i] >> plane) & 1u;
        vis[i] = bit ? 255 : 0;
    }
    return save_bmp_24(out_bmp, bmp.width, bmp.height, vis, err);
}

bool extract_lsb_to_file(const std::string& in_path,
                         const std::string& out_bin,
                         std::size_t max_bytes,
                         std::string& err) {
    std::vector<uint8_t> raw;
    if (!read_file_bytes(in_path, raw, err)) return false;
    std::string fmt = detect_container_format(raw);
    std::vector<uint8_t> extracted;

    if (fmt == "BMP") {
        BmpImage bmp;
        if (!load_bmp(in_path, bmp, err)) return false;
        extracted = extract_lsb_bits_from_bytes(bmp.rgb, max_bytes);
    } else if (fmt == "WAV") {
        WavAudio wav;
        if (!load_wav(in_path, wav, err)) return false;
        extracted = extract_lsb_bits_from_wav(wav.samples, max_bytes);
    } else {
        err = "Извлечение LSB поддерживается только для BMP и WAV";
        return false;
    }

    return write_file_bytes(out_bin, extracted, err);
}

bool extract_eof_to_file(const std::string& in_path,
                         const std::string& out_bin,
                         std::string& err) {
    AnalysisReport rep;
    if (!analyze_file(in_path, rep, err)) return false;
    if (rep.structural.trailing_data.empty()) {
        err = "В файле отсутствуют данные за концом контейнера (EOF хвост пуст)";
        return false;
    }
    return write_file_bytes(out_bin, rep.structural.trailing_data, err);
}

ActiveAttackResult active_attack_bmp(const std::string& in_path,
                                     const std::string& out_path,
                                     const std::string& mode,
                                     uint32_t seed) {
    ActiveAttackResult res;
    res.output_path = out_path;
    std::string err;
    BmpImage bmp;
    if (!load_bmp(in_path, bmp, err)) {
        res.message = err;
        return res;
    }

    if (mode == "strip-eof") {
        res.attack_name = "Удаление EOF-хвоста (Strip Trailing Bytes)";
        res.target_software = "EOF Append / File Binder";
        if (!save_bmp_24(out_path, bmp.width, bmp.height, bmp.rgb, err)) {
            res.message = err;
            return res;
        }
        res.success = true;
        res.mse = 0.0;
        res.psnr_db = 99.99;
        res.total_units = bmp.file_size;
        res.modified_units = bmp.trailing_data.size();
        res.message = "Удалено " + std::to_string(bmp.trailing_data.size()) +
                      " лишних байт за пределами пиксельного массива без искажения пикселей.";
        return res;
    }

    if (mode == "desync-crop") {
        res.attack_name = "Атака рассинхронизации (обрезка 1 столбца/строки)";
        res.target_software = "OpenStego RandomLSB, Hide4PGP, PRNG-схемы";
        if (bmp.width < 2 || bmp.height < 2) {
            res.message = "Изображение слишком мало для обрезки";
            return res;
        }
        int nw = bmp.width - 1;
        int nh = bmp.height - 1;
        std::vector<uint8_t> cropped(static_cast<std::size_t>(nw) * nh * 3);
        for (int y = 0; y < nh; ++y) {
            std::size_t src_row = static_cast<std::size_t>(y + 1) * static_cast<std::size_t>(bmp.width) * 3;
            std::size_t dst_row = static_cast<std::size_t>(y) * static_cast<std::size_t>(nw) * 3;
            std::memcpy(cropped.data() + dst_row, bmp.rgb.data() + src_row + 3, static_cast<std::size_t>(nw) * 3);
        }
        if (!save_bmp_24(out_path, nw, nh, cropped, err)) {
            res.message = err;
            return res;
        }
        res.success = true;
        res.total_units = bmp.rgb.size();
        res.modified_units = bmp.rgb.size() - cropped.size();
        res.psnr_db = 0.0; // Геометрическое изменение размеров
        res.message = "Выполнена обрезка (1 px слева и сверху), сетка PRNG полностью рассинхронизирована.";
        return res;
    }

    std::vector<uint8_t> attacked = bmp.rgb;
    std::mt19937 rng(seed);
    std::size_t changed = 0;

    if (mode == "lsb-zero") {
        res.attack_name = "Обнуление младших бит (LSB Zeroing)";
        res.target_software = "OpenStego, Stegano, S-Tools, SilentEye";
        for (uint8_t& px : attacked) {
            uint8_t nv = static_cast<uint8_t>(px & 0xFEu);
            if (nv != px) changed++;
            px = nv;
        }
    } else if (mode == "lsb-rand") {
        res.attack_name = "Случайная перезапись LSB (LSB Randomization)";
        res.target_software = "OpenStego, Stegano, S-Tools, SilentEye";
        std::uniform_int_distribution<int> bit_dist(0, 1);
        for (uint8_t& px : attacked) {
            uint8_t nv = static_cast<uint8_t>((px & 0xFEu) | static_cast<uint8_t>(bit_dist(rng)));
            if (nv != px) changed++;
            px = nv;
        }
    } else if (mode == "pm1-noise") {
        res.attack_name = "Микрошум +-1 (уничтожение LSB и LSB-Matching)";
        res.target_software = "LSB Replacement, LSB Matching (+-1), OpenStego, Hide4PGP";
        std::uniform_int_distribution<int> step_dist(0, 1);
        for (uint8_t& px : attacked) {
            int delta = step_dist(rng) ? 1 : -1;
            int val = static_cast<int>(px) + delta;
            if (val < 0) val = 1;
            if (val > 255) val = 254;
            uint8_t nv = static_cast<uint8_t>(val);
            if (nv != px) changed++;
            px = nv;
        }
    } else {
        res.message = "Неизвестный режим активной атаки для BMP: " + mode;
        return res;
    }

    if (!save_bmp_24(out_path, bmp.width, bmp.height, attacked, err)) {
        res.message = err;
        return res;
    }

    compute_mse_psnr(bmp.rgb, attacked, res.mse, res.psnr_db);
    res.total_units = bmp.rgb.size();
    res.modified_units = changed;
    res.success = true;
    res.message = "Активная атака успешно выполнена; визуальное качество сохранено (PSNR > 48 дБ).";
    return res;
}

ActiveAttackResult active_attack_wav(const std::string& in_path,
                                     const std::string& out_path,
                                     const std::string& mode,
                                     uint32_t seed) {
    ActiveAttackResult res;
    res.output_path = out_path;
    std::string err;
    WavAudio wav;
    if (!load_wav(in_path, wav, err)) {
        res.message = err;
        return res;
    }

    if (mode == "strip-eof") {
        res.attack_name = "Удаление EOF-хвоста WAV (Strip RIFF Trailing)";
        res.target_software = "WAV EOF Append";
        if (!save_wav_16(out_path, wav.channels, wav.sample_rate, wav.samples, err)) {
            res.message = err;
            return res;
        }
        res.success = true;
        res.snr_db = 99.99;
        res.total_units = wav.file_size;
        res.modified_units = wav.trailing_data.size();
        res.message = "Хвост за пределами RIFF удалён без изменения PCM-сэмплов.";
        return res;
    }

    std::vector<int16_t> attacked = wav.samples;
    std::mt19937 rng(seed);
    std::size_t changed = 0;

    if (mode == "lsb-zero") {
        res.attack_name = "Обнуление LSB аудиосэмплов (Audio LSB Zeroing)";
        res.target_software = "DeepSound, SilentEye Audio, Hide4PGP";
        for (int16_t& s : attacked) {
            uint16_t u = static_cast<uint16_t>(s);
            int16_t ns = static_cast<int16_t>(u & 0xFFFEu);
            if (ns != s) changed++;
            s = ns;
        }
    } else if (mode == "pm1-dither") {
        res.attack_name = "Неразличимый +-1 дизеринг PCM (Audio LSB Dither)";
        res.target_software = "DeepSound, SilentEye Audio, Audio LSB Matching";
        std::uniform_int_distribution<int> d(-1, 1);
        for (int16_t& s : attacked) {
            int delta = d(rng);
            if (delta == 0) delta = 1;
            int v = static_cast<int>(s) + delta;
            v = std::clamp(v, -32768, 32767);
            int16_t ns = static_cast<int16_t>(v);
            if (ns != s) changed++;
            s = ns;
        }
    } else {
        res.message = "Неизвестный режим активной атаки для WAV: " + mode;
        return res;
    }

    if (!save_wav_16(out_path, wav.channels, wav.sample_rate, attacked, err)) {
        res.message = err;
        return res;
    }

    res.snr_db = compute_audio_snr(wav.samples, attacked);
    res.total_units = wav.samples.size();
    res.modified_units = changed;
    res.success = true;
    res.message = "Аудиостеганография разрушена с сохранением высокого SNR.";
    return res;
}

ActiveAttackResult active_attack_jpeg_strip_eof(const std::string& in_path,
                                                const std::string& out_path) {
    ActiveAttackResult res;
    res.attack_name = "Очистка JPEG после маркера EOI (FF D9)";
    res.target_software = "JPEG EOF Append / File Binder";
    res.output_path = out_path;

    std::string err;
    JpegInfo jpg;
    if (!load_jpeg(in_path, jpg, err)) {
        res.message = err;
        return res;
    }
    if (jpg.eoi_end_offset == 0) {
        res.message = "Не найден маркер EOI (FF D9) в JPEG";
        return res;
    }

    std::vector<uint8_t> clean(jpg.raw_file.begin(),
                               jpg.raw_file.begin() + static_cast<std::ptrdiff_t>(jpg.eoi_end_offset));
    if (!write_file_bytes(out_path, clean, err)) {
        res.message = err;
        return res;
    }

    res.success = true;
    res.psnr_db = 99.99;
    res.total_units = jpg.file_size;
    res.modified_units = jpg.trailing_data.size();
    res.message = "Удалено " + std::to_string(jpg.trailing_data.size()) +
                  " скрытых байт после маркера FF D9; DCT-поток не пересжимался.";
    return res;
}

} // namespace stego
