#include "simulator.hpp"
#include "attacks.hpp"
#include "bmp.hpp"
#include "common.hpp"
#include "jpeg.hpp"
#include "wav.hpp"

#include <algorithm>
#include <cmath>
#include <filesystem>
#include <iomanip>
#include <iostream>
#include <numeric>
#include <random>
#include <sstream>
#include <vector>

namespace stego {

namespace {

uint32_t hash_key(const std::string& key) {
    uint32_t h = 2166136261u;
    for (uint8_t c : key) {
        h ^= c;
        h *= 16777619u;
    }
    return h ? h : 0xCAFEBABEu;
}

std::vector<int> build_payload_bits(const std::string& secret, std::size_t target_bits) {
    std::string padded = secret;
    if (padded.empty()) padded = "SECRET_PAYLOAD";
    std::vector<int> bits;
    bits.reserve(target_bits);

    // Записываем сначала сам секрет (с нуль-терминатором), далее повторяем/дополняем
    // псевдослучайным шумом до нужной ёмкости fill_percent, чтобы имитировать
    // реальный файл или сжатый/зашифрованный контейнер.
    for (uint8_t ch : padded) {
        for (int b = 7; b >= 0; --b) {
            if (bits.size() < target_bits) bits.push_back((ch >> b) & 1);
        }
    }
    for (int b = 7; b >= 0 && bits.size() < target_bits; --b) {
        bits.push_back(0);
    }
    std::mt19937 rng(0x9E3779B9u);
    std::uniform_int_distribution<int> bd(0, 1);
    while (bits.size() < target_bits) {
        bits.push_back(bd(rng));
    }
    return bits;
}

} // namespace

bool generate_clean_bmp(const std::string& path, int width, int height, std::string& err) {
    int w = std::max(32, width);
    int h = std::max(32, height);
    std::vector<uint8_t> rgb(static_cast<std::size_t>(w) * static_cast<std::size_t>(h) * 3);

    std::mt19937 rng(424242u);
    std::normal_distribution<double> noise(0.0, 2.2);

    for (int y = 0; y < h; ++y) {
        for (int x = 0; x < w; ++x) {
            double u = static_cast<double>(x) / static_cast<double>(w);
            double v = static_cast<double>(y) / static_cast<double>(h);
            double r = 115.0 + 75.0 * std::sin(u * 4.2 + v * 1.5) + 25.0 * std::cos(u * 13.0) + noise(rng);
            double g = 128.0 + 65.0 * std::cos(v * 3.8 - u * 2.1) + 22.0 * std::sin(v * 11.0) + noise(rng);
            double b = 120.0 + 70.0 * std::sin((u + v) * 3.5) + 20.0 * std::cos((u - v) * 9.0) + noise(rng);

            std::size_t idx = (static_cast<std::size_t>(y) * w + x) * 3;
            rgb[idx + 0] = static_cast<uint8_t>(std::clamp(static_cast<int>(std::lround(r)), 0, 255));
            rgb[idx + 1] = static_cast<uint8_t>(std::clamp(static_cast<int>(std::lround(g)), 0, 255));
            rgb[idx + 2] = static_cast<uint8_t>(std::clamp(static_cast<int>(std::lround(b)), 0, 255));
        }
    }
    return save_bmp_24(path, w, h, rgb, err);
}

bool generate_clean_wav(const std::string& path, double duration_sec, std::string& err) {
    constexpr uint32_t sr = 44100;
    std::size_t count = static_cast<std::size_t>(std::max(0.2, duration_sec) * sr);
    std::vector<int16_t> samples(count);
    std::mt19937 rng(777u);
    std::normal_distribution<double> noise(0.0, 0.6);
    constexpr double PI = 3.14159265358979323846;

    for (std::size_t i = 0; i < count; ++i) {
        double t = static_cast<double>(i) / static_cast<double>(sr);
        double sig = 12000.0 * std::sin(2.0 * PI * 440.0 * t)
                   + 6000.0 * std::sin(2.0 * PI * 660.0 * t)
                   + 3000.0 * std::cos(2.0 * PI * 1100.0 * t)
                   + noise(rng);
        samples[i] = static_cast<int16_t>(std::clamp(static_cast<int>(std::lround(sig)), -32767, 32767));
    }
    return save_wav_16(path, 1, sr, samples, err);
}

bool simulate_embed(const std::string& method,
                    const std::string& cover_path,
                    const std::string& out_path,
                    const std::string& secret,
                    int fill_percent,
                    const std::string& key,
                    std::string& err) {
    int fill = std::clamp(fill_percent, 1, 100);

    if (method == "jsteg-dct") {
        return generate_test_jpeg(out_path, 256, 256, JpegEmbedMode::JSTEG, secret, err);
    }
    if (method == "f5-dct") {
        return generate_test_jpeg(out_path, 256, 256, JpegEmbedMode::F5, secret, err);
    }
    if (method == "eof") {
        std::vector<uint8_t> raw;
        if (!read_file_bytes(cover_path, raw, err)) return false;
        raw.insert(raw.end(), secret.begin(), secret.end());
        return write_file_bytes(out_path, raw, err);
    }
    if (method == "wav-lsb") {
        WavAudio wav;
        if (!load_wav(cover_path, wav, err)) return false;
        std::size_t target_bits = (wav.samples.size() * static_cast<std::size_t>(fill)) / 100;
        target_bits = std::max<std::size_t>(target_bits, (secret.size() + 1) * 8);
        target_bits = std::min(target_bits, wav.samples.size());
        auto bits = build_payload_bits(secret, target_bits);
        for (std::size_t i = 0; i < bits.size(); ++i) {
            uint16_t u = static_cast<uint16_t>(wav.samples[i]);
            u = static_cast<uint16_t>((u & 0xFFFEu) | static_cast<uint16_t>(bits[i]));
            wav.samples[i] = static_cast<int16_t>(u);
        }
        return save_wav_16(out_path, wav.channels, wav.sample_rate, wav.samples, err);
    }

    // Методы для BMP
    BmpImage bmp;
    if (!load_bmp(cover_path, bmp, err)) return false;

    std::size_t capacity = bmp.rgb.size();
    std::size_t target_bits = (capacity * static_cast<std::size_t>(fill)) / 100;
    target_bits = std::max<std::size_t>(target_bits, std::min(capacity, (secret.size() + 1) * 8));
    target_bits = std::min(target_bits, capacity);
    auto bits = build_payload_bits(secret, target_bits);

    if (method == "seq-lsb") {
        for (std::size_t i = 0; i < bits.size(); ++i) {
            bmp.rgb[i] = static_cast<uint8_t>((bmp.rgb[i] & 0xFEu) | static_cast<uint8_t>(bits[i]));
        }
        return save_bmp_24(out_path, bmp.width, bmp.height, bmp.rgb, err);
    }
    if (method == "rand-lsb") {
        std::vector<std::size_t> order(capacity);
        std::iota(order.begin(), order.end(), 0);
        std::mt19937 rng(hash_key(key));
        std::shuffle(order.begin(), order.end(), rng);
        for (std::size_t i = 0; i < bits.size(); ++i) {
            std::size_t pos = order[i];
            bmp.rgb[pos] = static_cast<uint8_t>((bmp.rgb[pos] & 0xFEu) | static_cast<uint8_t>(bits[i]));
        }
        return save_bmp_24(out_path, bmp.width, bmp.height, bmp.rgb, err);
    }
    if (method == "lsb-match") {
        std::vector<std::size_t> order(capacity);
        std::iota(order.begin(), order.end(), 0);
        std::mt19937 rng(hash_key(key));
        std::shuffle(order.begin(), order.end(), rng);
        std::uniform_int_distribution<int> sign_dist(0, 1);
        for (std::size_t i = 0; i < bits.size(); ++i) {
            std::size_t pos = order[i];
            uint8_t px = bmp.rgb[pos];
            if ((px & 1u) != static_cast<uint8_t>(bits[i])) {
                int delta = sign_dist(rng) ? 1 : -1;
                if (px == 0) delta = 1;
                else if (px == 255) delta = -1;
                bmp.rgb[pos] = static_cast<uint8_t>(static_cast<int>(px) + delta);
            }
        }
        return save_bmp_24(out_path, bmp.width, bmp.height, bmp.rgb, err);
    }

    err = "Неизвестный метод симуляции: " + method;
    return false;
}

double measure_seq_lsb_bit_accuracy(const std::string& bmp_path, const std::string& expected_secret) {
    BmpImage bmp;
    std::string err;
    if (!load_bmp(bmp_path, bmp, err) || expected_secret.empty()) return 0.0;
    std::size_t total_bits = std::min(bmp.rgb.size(), expected_secret.size() * 8);
    if (total_bits == 0) return 0.0;

    std::size_t matched = 0;
    for (std::size_t i = 0; i < total_bits; ++i) {
        uint8_t ch = static_cast<uint8_t>(expected_secret[i / 8]);
        int expected_bit = (ch >> (7 - (i % 8))) & 1;
        int got_bit = bmp.rgb[i] & 1;
        if (expected_bit == got_bit) matched++;
    }
    return static_cast<double>(matched) / static_cast<double>(total_bits);
}

int run_full_demo(const std::string& out_dir) {
    namespace fs = std::filesystem;
    std::error_code ec;
    fs::create_directories(out_dir, ec);
    if (ec) {
        std::cerr << "Ошибка создания директории " << out_dir << ": " << ec.message() << "\n";
        return 1;
    }

    std::string err;
    const std::string clean_bmp = out_dir + "/01_clean.bmp";
    const std::string stego_seq = out_dir + "/02_stego_seq_lsb.bmp";
    const std::string stego_rnd = out_dir + "/03_stego_openstego_rand.bmp";
    const std::string stego_eof = out_dir + "/04_stego_eof.bmp";
    const std::string vis_bmp   = out_dir + "/05_visual_attack_seq.bmp";
    const std::string att_pm1   = out_dir + "/06_attacked_pm1.bmp";
    const std::string clean_jpg = out_dir + "/07_clean.jpg";
    const std::string jsteg_jpg = out_dir + "/08_jsteg.jpg";
    const std::string f5_jpg    = out_dir + "/09_f5.jpg";
    const std::string clean_wav = out_dir + "/10_clean.wav";
    const std::string stego_wav = out_dir + "/11_deepsound_lsb.wav";
    const std::string att_wav   = out_dir + "/12_attacked_wav_dither.wav";

    const std::string secret = "EXAM_SECRET_2026:Steganalysis_Attack_Success!";

    std::cout << "=== ДЕМОНСТРАЦИОННЫЙ ПОЛИГОН АТАК НА СТЕГАНОГРАФИЧЕСКОЕ ПО ===\n";
    std::cout << "Каталог стенда: " << out_dir << "\n\n";

    if (!generate_clean_bmp(clean_bmp, 256, 256, err) ||
        !simulate_embed("seq-lsb", clean_bmp, stego_seq, secret, 50, "key1", err) ||
        !simulate_embed("rand-lsb", clean_bmp, stego_rnd, secret, 50, "openstego_pass", err) ||
        !simulate_embed("eof", clean_bmp, stego_eof, "PK\x03\x04HIDDEN_ARCHIVE_PAYLOAD", 10, "", err) ||
        !generate_lsb_visual_bmp(stego_seq, vis_bmp, 0, err) ||
        !generate_test_jpeg(clean_jpg, 256, 256, JpegEmbedMode::CLEAN, "", err) ||
        !generate_test_jpeg(jsteg_jpg, 256, 256, JpegEmbedMode::JSTEG, secret, err) ||
        !generate_test_jpeg(f5_jpg, 256, 256, JpegEmbedMode::F5, secret, err) ||
        !generate_clean_wav(clean_wav, 1.0, err) ||
        !simulate_embed("wav-lsb", clean_wav, stego_wav, secret, 60, "", err)) {
        std::cerr << "Ошибка подготовки стенда: " << err << "\n";
        return 1;
    }

    std::vector<std::string> targets = {
        clean_bmp, stego_seq, stego_rnd, stego_eof,
        clean_jpg, jsteg_jpg, f5_jpg,
        clean_wav, stego_wav
    };

    std::cout << std::left << std::setw(30) << "Контейнер"
              << std::setw(14) << "Chi2 p"
              << std::setw(10) << "RS (%)"
              << std::setw(10) << "SPA (%)"
              << std::setw(12) << "EOF (Б)"
              << "Вердикт\n";
    std::cout << std::string(96, '-') << "\n";

    for (const auto& f : targets) {
        AnalysisReport rep;
        if (!analyze_file(f, rep, err)) {
            std::cout << f << " -> ОШИБКА: " << err << "\n";
            continue;
        }
        std::string fname = fs::path(f).filename().string();
        std::ostringstream chi_s, rs_s, spa_s;
        chi_s << std::fixed << std::setprecision(4);
        rs_s << std::fixed << std::setprecision(1);
        spa_s << std::fixed << std::setprecision(1);

        if (rep.jpeg_dct.decoded) {
            chi_s << std::max(rep.jpeg_dct.jsteg_pvalue, rep.jpeg_dct.jsteg_max_prefix_p) << " (DCT)";
            rs_s << "b1=" << std::setprecision(2) << rep.jpeg_dct.f5_cal_beta1;
            spa_s << "nz=" << std::setprecision(2) << rep.jpeg_dct.f5_cal_nz_ratio;
        } else {
            chi_s << (rep.chi2.valid ? rep.chi2.p_value : 0.0);
            if (rep.rs.valid) rs_s << (rep.rs.avg_est * 100.0); else rs_s << "-";
            if (rep.spa.valid) spa_s << (rep.spa.avg_est * 100.0); else spa_s << "-";
        }

        std::cout << std::left << std::setw(30) << fname
                  << std::setw(14) << chi_s.str()
                  << std::setw(10) << rs_s.str()
                  << std::setw(10) << spa_s.str()
                  << std::setw(12) << rep.structural.trailing_bytes
                  << verdict_to_string(rep.verdict) << "\n";
    }

    // Демонстрация активных атак
    std::cout << "\n--- Активные разрушающие атаки ---\n";
    double acc_before = measure_seq_lsb_bit_accuracy(stego_seq, secret);
    auto bmp_att = active_attack_bmp(stego_seq, att_pm1, "pm1-noise", 999u);
    double acc_after = measure_seq_lsb_bit_accuracy(att_pm1, secret);

    std::cout << "[BMP] " << bmp_att.attack_name << "\n"
              << "  PSNR = " << std::fixed << std::setprecision(2) << bmp_att.psnr_db << " дБ, "
              << "MSE = " << bmp_att.mse << "\n"
              << "  Сохранность бит секрета: до атаки = " << (acc_before * 100.0)
              << "%, после атаки = " << (acc_after * 100.0) << "% (полное разрушение!)\n";

    auto wav_att = active_attack_wav(stego_wav, att_wav, "pm1-dither", 999u);
    std::cout << "[WAV] " << wav_att.attack_name << "\n"
              << "  SNR = " << std::fixed << std::setprecision(2) << wav_att.snr_db << " дБ, "
              << "изменено сэмплов = " << wav_att.modified_units << " / " << wav_att.total_units << "\n";

    std::cout << "\nВизуальная LSB-плоскость сохранена в: " << vis_bmp << "\n";
    return 0;
}

} // namespace stego
