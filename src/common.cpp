#include "common.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <fstream>
#include <limits>

namespace stego {

namespace {

// Вычисление неполной гамма-функции P(a, x) через разложение в ряд (для x < a + 1).
double gamma_p_series(double a, double x) {
    constexpr int max_iter = 500;
    constexpr double eps = 1e-12;
    if (x <= 0.0) return 0.0;
    double gln = std::lgamma(a);
    double ap = a;
    double sum = 1.0 / a;
    double del = sum;
    for (int n = 1; n <= max_iter; ++n) {
        ap += 1.0;
        del *= x / ap;
        sum += del;
        if (std::abs(del) < std::abs(sum) * eps) {
            break;
        }
    }
    return sum * std::exp(-x + a * std::log(x) - gln);
}

// Вычисление Q(a, x) = 1 - P(a, x) через непрерывную дробь (для x >= a + 1).
double gamma_q_cf(double a, double x) {
    constexpr int max_iter = 500;
    constexpr double eps = 1e-12;
    constexpr double fpmin = 1e-300;
    double gln = std::lgamma(a);
    double b = x + 1.0 - a;
    double c = 1.0 / fpmin;
    double d = 1.0 / b;
    double h = d;
    for (int i = 1; i <= max_iter; ++i) {
        double an = -static_cast<double>(i) * (static_cast<double>(i) - a);
        b += 2.0;
        d = an * d + b;
        if (std::abs(d) < fpmin) d = fpmin;
        c = b + an / c;
        if (std::abs(c) < fpmin) c = fpmin;
        d = 1.0 / d;
        double del = d * c;
        h *= del;
        if (std::abs(del - 1.0) < eps) {
            break;
        }
    }
    return std::exp(-x + a * std::log(x) - gln) * h;
}

double regularized_gamma_q(double a, double x) {
    if (x < 0.0 || a <= 0.0) return 0.0;
    if (x == 0.0) return 1.0;
    if (x < a + 1.0) {
        return std::clamp(1.0 - gamma_p_series(a, x), 0.0, 1.0);
    }
    return std::clamp(gamma_q_cf(a, x), 0.0, 1.0);
}

std::pair<double, int> compute_pov_chi2_slice(const std::vector<uint8_t>& bytes, std::size_t count) {
    std::array<std::size_t, 256> freq{};
    for (std::size_t i = 0; i < count; ++i) {
        freq[bytes[i]]++;
    }

    double chi2 = 0.0;
    int active_pairs = 0;
    for (int k = 0; k < 128; ++k) {
        std::size_t c0 = freq[2 * k];
        std::size_t c1 = freq[2 * k + 1];
        std::size_t sum = c0 + c1;
        if (sum >= 4) {
            double diff = static_cast<double>(c0) - static_cast<double>(c1);
            chi2 += (diff * diff) / static_cast<double>(sum);
            active_pairs++;
        }
    }

    // Запасной проход для очень коротких фрагментов
    if (active_pairs == 0) {
        for (int k = 0; k < 128; ++k) {
            std::size_t sum = freq[2 * k] + freq[2 * k + 1];
            if (sum > 0) {
                double diff = static_cast<double>(freq[2 * k]) - static_cast<double>(freq[2 * k + 1]);
                chi2 += (diff * diff) / static_cast<double>(sum);
                active_pairs++;
            }
        }
    }

    return {chi2, active_pairs};
}

} // namespace

std::string verdict_to_string(Verdict v) {
    switch (v) {
        case Verdict::CLEAN:
            return "ЧИСТО (признаков встраивания не выявлено)";
        case Verdict::SUSPICIOUS:
            return "ПОДОЗРИТЕЛЬНО (требуется углублённая проверка)";
        case Verdict::STEGO_DETECTED:
            return "ОБНАРУЖЕНО ВСТРАИВАНИЕ (стегоконтейнер)";
    }
    return "НЕИЗВЕСТНО";
}

double chi2_p_value(double chi2, int df) {
    if (df <= 0 || chi2 < 0.0) return 0.0;
    return regularized_gamma_q(0.5 * static_cast<double>(df), 0.5 * chi2);
}

ChiSquareResult run_byte_chi2(const std::vector<uint8_t>& bytes, int step_percent) {
    ChiSquareResult res;
    if (bytes.size() < 64 || step_percent <= 0) {
        return res;
    }

    res.valid = true;
    int last_high_p_percent = 0;

    for (int pct = step_percent; pct <= 100; pct += step_percent) {
        std::size_t count = (bytes.size() * static_cast<std::size_t>(pct)) / 100;
        if (count < 32) continue;

        auto [chi2, df] = compute_pov_chi2_slice(bytes, count);
        double p = chi2_p_value(chi2, df);
        res.prefix_curve.emplace_back(pct, p);
        if (p >= 0.50) {
            last_high_p_percent = pct;
        }
        if (pct == 100) {
            res.chi2 = chi2;
            res.df = df;
            res.p_value = p;
        }
    }

    if (res.prefix_curve.empty()) {
        auto [chi2, df] = compute_pov_chi2_slice(bytes, bytes.size());
        res.chi2 = chi2;
        res.df = df;
        res.p_value = chi2_p_value(chi2, df);
    }

    // Оценка границы последовательного заполнения
    if (last_high_p_percent > 0) {
        res.estimated_fill_ratio = static_cast<double>(last_high_p_percent) / 100.0;
    }
    return res;
}

double shannon_entropy(const std::vector<uint8_t>& data, std::size_t max_len) {
    if (data.empty()) return 0.0;
    std::size_t n = std::min(data.size(), max_len);
    std::array<std::size_t, 256> counts{};
    for (std::size_t i = 0; i < n; ++i) {
        counts[data[i]]++;
    }
    double entropy = 0.0;
    double dn = static_cast<double>(n);
    for (std::size_t c : counts) {
        if (c > 0) {
            double p = static_cast<double>(c) / dn;
            entropy -= p * std::log2(p);
        }
    }
    return entropy;
}

std::string extract_printable_preview(const std::vector<uint8_t>& data, std::size_t max_chars) {
    std::string out;
    out.reserve(std::min(max_chars, data.size()));
    std::size_t limit = std::min(data.size(), max_chars * 2);
    for (std::size_t i = 0; i < limit && out.size() < max_chars; ++i) {
        uint8_t ch = data[i];
        if (ch >= 32 && ch <= 126) {
            out.push_back(static_cast<char>(ch));
        } else if (ch == '\n' || ch == '\r' || ch == '\t') {
            out.push_back(' ');
        } else if (!out.empty() && out.back() != '.') {
            out.push_back('.');
        }
    }
    return out;
}

std::vector<SignatureMatch> scan_signatures(const std::vector<uint8_t>& data) {
    struct Pattern {
        const char* name;
        std::vector<uint8_t> magic;
    };

    static const std::vector<Pattern> patterns = {
        {"ZIP / DOCX / XLSX (PK)", {'P', 'K', 0x03, 0x04}},
        {"PDF Document (%PDF-)", {'%', 'P', 'D', 'F', '-'}},
        {"PNG Image", {0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A}},
        {"RAR Archive", {'R', 'a', 'r', '!', 0x1A, 0x07}},
        {"7z Archive", {'7', 'z', 0xBC, 0xAF, 0x27, 0x1C}},
        {"GZIP Stream", {0x1F, 0x8B, 0x08}},
        {"OpenStego Marker", {'O', 'P', 'E', 'N', 'S', 'T', 'E', 'G', 'O'}},
        {"StegHide/Text Marker", {'S', 'T', 'E', 'G', 'O'}},
        {"ELF Binary", {0x7F, 'E', 'L', 'F'}}
    };

    std::vector<SignatureMatch> matches;
    std::size_t scan_limit = std::min<std::size_t>(data.size(), 1024 * 1024);

    for (const auto& pat : patterns) {
        if (pat.magic.size() > scan_limit) continue;
        auto it = std::search(data.begin(), data.begin() + static_cast<std::ptrdiff_t>(scan_limit),
                              pat.magic.begin(), pat.magic.end());
        if (it != data.begin() + static_cast<std::ptrdiff_t>(scan_limit)) {
            std::size_t off = static_cast<std::size_t>(std::distance(data.begin(), it));
            std::vector<uint8_t> sub(data.begin() + static_cast<std::ptrdiff_t>(off),
                                     data.begin() + static_cast<std::ptrdiff_t>(std::min(scan_limit, off + 48)));
            matches.push_back({pat.name, off, extract_printable_preview(sub, 48)});
        }
    }

    // Поиск длинных читаемых ASCII-строк в начале буфера (до 4 КБ)
    std::size_t ascii_limit = std::min<std::size_t>(data.size(), 4096);
    std::size_t run_start = 0;
    std::size_t run_len = 0;
    for (std::size_t i = 0; i <= ascii_limit; ++i) {
        bool ok = (i < ascii_limit) &&
                  ((data[i] >= 32 && data[i] <= 126) || data[i] == '\n' || data[i] == '\t');
        if (ok) {
            if (run_len == 0) run_start = i;
            run_len++;
        } else {
            if (run_len >= 12) {
                std::string s(reinterpret_cast<const char*>(data.data() + run_start),
                              std::min<std::size_t>(run_len, 80));
                matches.push_back({"Читаемый ASCII-фрагмент", run_start, s});
                if (matches.size() >= 8) break;
            }
            run_len = 0;
        }
    }

    return matches;
}

void compute_mse_psnr(const std::vector<uint8_t>& orig,
                      const std::vector<uint8_t>& mod,
                      double& mse_out,
                      double& psnr_out) {
    std::size_t n = std::min(orig.size(), mod.size());
    if (n == 0) {
        mse_out = 0.0;
        psnr_out = 0.0;
        return;
    }
    double sum_sq = 0.0;
    for (std::size_t i = 0; i < n; ++i) {
        double d = static_cast<double>(orig[i]) - static_cast<double>(mod[i]);
        sum_sq += d * d;
    }
    mse_out = sum_sq / static_cast<double>(n);
    if (mse_out < 1e-12) {
        psnr_out = 99.99;
    } else {
        psnr_out = 10.0 * std::log10((255.0 * 255.0) / mse_out);
    }
}

double compute_audio_snr(const std::vector<int16_t>& orig,
                         const std::vector<int16_t>& mod) {
    std::size_t n = std::min(orig.size(), mod.size());
    if (n == 0) return 0.0;
    double sig_pow = 0.0;
    double noise_pow = 0.0;
    for (std::size_t i = 0; i < n; ++i) {
        double s = static_cast<double>(orig[i]);
        double d = s - static_cast<double>(mod[i]);
        sig_pow += s * s;
        noise_pow += d * d;
    }
    if (noise_pow < 1e-12) return 99.99;
    if (sig_pow < 1e-12) return 0.0;
    return 10.0 * std::log10(sig_pow / noise_pow);
}

bool read_file_bytes(const std::string& path, std::vector<uint8_t>& out, std::string& err) {
    std::ifstream ifs(path, std::ios::binary | std::ios::ate);
    if (!ifs) {
        err = "Не удалось открыть файл для чтения: " + path;
        return false;
    }
    std::streamsize sz = ifs.tellg();
    if (sz < 0) {
        err = "Ошибка определения размера файла: " + path;
        return false;
    }
    ifs.seekg(0, std::ios::beg);
    out.resize(static_cast<std::size_t>(sz));
    if (sz > 0 && !ifs.read(reinterpret_cast<char*>(out.data()), sz)) {
        err = "Ошибка чтения файла: " + path;
        return false;
    }
    return true;
}

bool write_file_bytes(const std::string& path, const std::vector<uint8_t>& data, std::string& err) {
    std::ofstream ofs(path, std::ios::binary);
    if (!ofs) {
        err = "Не удалось открыть файл для записи: " + path;
        return false;
    }
    if (!data.empty()) {
        ofs.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
    }
    if (!ofs) {
        err = "Ошибка записи файла: " + path;
        return false;
    }
    return true;
}

} // namespace stego
