#include "attacks.hpp"
#include "common.hpp"
#include "jpeg.hpp"
#include "simulator.hpp"

#include <algorithm>
#include <filesystem>
#include <iomanip>
#include <iostream>
#include <limits>
#include <string>
#include <vector>

namespace {

void print_banner() {
    std::cout << "=====================================================================\n"
              << "  StegoAttack — лёгкий инструмент атак на стеганографическое ПО\n"
              << "  Атаки: Chi-Square, RS, SPA, JPEG DCT (JSteg/F5), EOF, Active LSB\n"
              << "=====================================================================\n";
}

void print_help() {
    print_banner();
    std::cout << "\nИспользование (CLI):\n"
              << "  stego_attack                                      Интерактивное меню\n"
              << "  stego_attack analyze <файл>                       Комплексная пассивная атака\n"
              << "  stego_attack visual <in.bmp> <out.bmp> [бит=0]    Визуальная атака битовой плоскости\n"
              << "  stego_attack extract-lsb <файл> <out.bin> [байт]  Извлечение сырого LSB-потока\n"
              << "  stego_attack extract-eof <файл> <out.bin>         Извлечение хвоста после EOF\n"
              << "  stego_attack attack <режим> <вход> <выход>        Активная разрушающая атака:\n"
              << "      BMP: lsb-zero | lsb-rand | pm1-noise | desync-crop | strip-eof\n"
              << "      WAV: lsb-zero | pm1-dither | strip-eof\n"
              << "      JPG: strip-eof\n"
              << "  stego_attack gen-cover <bmp|wav|jpg> <выход>      Создать чистый эталонный контейнер\n"
              << "  stego_attack embed <метод> <cover> <out> <текст> [fill%=50] [ключ]\n"
              << "      Методы: seq-lsb, rand-lsb, lsb-match, eof, wav-lsb, jsteg-dct, f5-dct\n"
              << "  stego_attack demo [каталог=./demo_stand]          Полный демонстрационный стенд\n\n";
}

void print_report(const stego::AnalysisReport& r) {
    std::cout << "\n------------------- ОТЧЁТ ПАССИВНОЙ АТАКИ -------------------\n";
    std::cout << "Файл:           " << r.file_path << "\n";
    std::cout << "Формат:         " << r.format << "\n";
    std::cout << "Размер файла:   " << r.structural.file_size << " Б"
              << " (ожидаемый размер контейнера: " << r.structural.expected_size << " Б)\n";
    std::cout << "Вердикт:        " << stego::verdict_to_string(r.verdict) << "\n";
    std::cout << "Вероятное ПО:   " << r.suspected_software << "\n";
    std::cout << "Заключение:     " << r.summary << "\n";

    if (r.chi2.valid) {
        std::cout << "\n[1] Атака Хи-квадрат (Westfeld & Pfitzmann, 1999):\n"
                  << "    chi2 = " << std::fixed << std::setprecision(2) << r.chi2.chi2
                  << " (df = " << r.chi2.df << "), p-value = " << std::setprecision(4) << r.chi2.p_value
                  << ", оценка заполнения = " << std::setprecision(1)
                  << (r.chi2.estimated_fill_ratio * 100.0) << "%\n";
        if (!r.chi2.prefix_curve.empty()) {
            std::cout << "    Кривая по префиксам (p >= 0.5 -> выровнено): ";
            for (const auto& pt : r.chi2.prefix_curve) {
                std::cout << pt.first << "%:" << std::setprecision(2) << pt.second << " ";
            }
            std::cout << "\n";
        }
    }

    if (r.rs.valid) {
        std::cout << "\n[2] RS-стегоанализ (Fridrich et al., 2001):\n"
                  << std::fixed << std::setprecision(2)
                  << "    R=" << (r.rs.r_est * 100.0) << "%  G=" << (r.rs.g_est * 100.0)
                  << "%  B=" << (r.rs.b_est * 100.0) << "%  | Среднее = "
                  << (r.rs.avg_est * 100.0) << "%\n";
    }

    if (r.spa.valid) {
        std::cout << "\n[3] Sample Pairs Analysis / SPA (Dumitrescu et al., 2003):\n"
                  << std::fixed << std::setprecision(2)
                  << "    R=" << (r.spa.r_est * 100.0) << "%  G=" << (r.spa.g_est * 100.0)
                  << "%  B=" << (r.spa.b_est * 100.0) << "%  | Среднее = "
                  << (r.spa.avg_est * 100.0) << "%\n";
    }

    if (!r.lsb_extract.raw_bytes.empty()) {
        std::cout << "\n[4] Анализ извлечённого LSB-потока:\n"
                  << "    Энтропия (до 8 КБ) = " << std::fixed << std::setprecision(3)
                  << r.lsb_extract.lsb_entropy << " бит/байт\n"
                  << "    Превью ASCII: " << r.lsb_extract.printable_preview << "\n";
        for (const auto& s : r.lsb_extract.signatures) {
            std::cout << "    [!] Сигнатура @ +" << s.offset << ": " << s.name
                      << " -> \"" << s.preview << "\"\n";
        }
    }

    if (r.jpeg_dct.decoded || r.jpeg_dct.is_progressive) {
        std::cout << "\n[5] Атаки на JPEG DCT (JSteg / F5 / OutGuess):\n"
                  << "    " << r.jpeg_dct.note << "\n";
        if (r.jpeg_dct.decoded) {
            std::cout << "    JSteg Chi2 = " << std::fixed << std::setprecision(2) << r.jpeg_dct.jsteg_chi2
                      << " (df=" << r.jpeg_dct.jsteg_df << "), p-value = "
                      << std::setprecision(4) << r.jpeg_dct.jsteg_pvalue
                      << ", max prefix p = " << r.jpeg_dct.jsteg_max_prefix_p << "\n"
                      << "    F5 калибровка: доля нулей = " << std::setprecision(1)
                      << (r.jpeg_dct.f5_zero_ratio * 100.0) << "%, beta1 (+-1/cal) = "
                      << std::setprecision(3) << r.jpeg_dct.f5_cal_beta1
                      << ", nz/cal = " << r.jpeg_dct.f5_cal_nz_ratio << "\n"
                      << "    Гистограмма AC [-4..+4]: ";
            for (const auto& kv : r.jpeg_dct.histogram) {
                if (kv.first >= -4 && kv.first <= 4) {
                    std::cout << kv.first << ":" << kv.second << " ";
                }
            }
            std::cout << "\n";
        }
    }

    if (r.structural.trailing_bytes > 0 || !r.structural.metadata_notes.empty()) {
        std::cout << "\n[6] Структурный анализ / EOF / Метаданные:\n";
        if (r.structural.trailing_bytes > 0) {
            std::cout << "    [!] Обнаружен EOF-хвост: " << r.structural.trailing_bytes << " Б\n";
            std::cout << "    Превью хвоста: "
                      << stego::extract_printable_preview(r.structural.trailing_data, 100) << "\n";
            for (const auto& s : r.structural.signatures) {
                std::cout << "    [!] Сигнатура в хвосте @ +" << s.offset << ": " << s.name << "\n";
            }
        }
        for (const auto& note : r.structural.metadata_notes) {
            std::cout << "    - " << note << "\n";
        }
    }
    std::cout << "--------------------------------------------------------------\n";
}

std::string detect_ext_lower(const std::string& path) {
    auto ext = std::filesystem::path(path).extension().string();
    std::transform(ext.begin(), ext.end(), ext.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return ext;
}

stego::ActiveAttackResult run_active_dispatch(const std::string& mode,
                                              const std::string& in_path,
                                              const std::string& out_path) {
    std::vector<uint8_t> head;
    std::string err;
    if (!stego::read_file_bytes(in_path, head, err)) {
        stego::ActiveAttackResult r;
        r.message = err;
        return r;
    }
    if (head.size() >= 2 && head[0] == 'B' && head[1] == 'M') {
        return stego::active_attack_bmp(in_path, out_path, mode);
    }
    if (head.size() >= 12 && head[0] == 'R' && head[1] == 'I' && head[2] == 'F' && head[3] == 'F') {
        return stego::active_attack_wav(in_path, out_path, mode);
    }
    if (head.size() >= 2 && head[0] == 0xFF && head[1] == 0xD8 && mode == "strip-eof") {
        return stego::active_attack_jpeg_strip_eof(in_path, out_path);
    }
    std::string ext = detect_ext_lower(in_path);
    stego::ActiveAttackResult r;
    r.message = "Режим '" + mode + "' не поддерживается для формата файла (" + ext + ")";
    return r;
}

std::string read_line_prompt(const std::string& prompt) {
    std::cout << prompt;
    std::string s;
    std::getline(std::cin, s);
    return s;
}

int interactive_menu() {
    print_banner();
    while (true) {
        std::cout << "\nВыберите действие:\n"
                  << "  1. Пассивная атака (стегоанализ файла BMP / JPEG / WAV)\n"
                  << "  2. Визуальная атака LSB (сохранение битовой плоскости BMP)\n"
                  << "  3. Извлечение LSB или EOF-хвоста в файл\n"
                  << "  4. Активная разрушающая атака (подавление встроенных данных)\n"
                  << "  5. Эмулятор стего-ПО (создать контейнер или встроить секрет)\n"
                  << "  6. Запустить готовый демонстрационный полигон (demo)\n"
                  << "  0. Выход\n"
                  << "> ";
        std::string choice;
        if (!std::getline(std::cin, choice)) break;

        if (choice == "0" || choice == "q" || choice == "exit") {
            break;
        } else if (choice == "1") {
            std::string p = read_line_prompt("Путь к файлу: ");
            stego::AnalysisReport rep;
            std::string err;
            if (stego::analyze_file(p, rep, err)) {
                print_report(rep);
            } else {
                std::cout << "Ошибка: " << err << "\n";
            }
        } else if (choice == "2") {
            std::string in_p = read_line_prompt("Входной BMP: ");
            std::string out_p = read_line_prompt("Выходной BMP визуализации: ");
            std::string plane_s = read_line_prompt("Битовая плоскость (0..7, по умолч. 0): ");
            int plane = plane_s.empty() ? 0 : std::stoi(plane_s);
            std::string err;
            if (stego::generate_lsb_visual_bmp(in_p, out_p, plane, err)) {
                std::cout << "Визуальная атака сохранена в: " << out_p << "\n";
            } else {
                std::cout << "Ошибка: " << err << "\n";
            }
        } else if (choice == "3") {
            std::string kind = read_line_prompt("Тип извлечения (lsb / eof): ");
            std::string in_p = read_line_prompt("Входной файл: ");
            std::string out_p = read_line_prompt("Выходной бинарный файл: ");
            std::string err;
            bool ok = false;
            if (kind == "eof") {
                ok = stego::extract_eof_to_file(in_p, out_p, err);
            } else {
                ok = stego::extract_lsb_to_file(in_p, out_p, 8192, err);
            }
            std::cout << (ok ? ("Сохранено в " + out_p) : ("Ошибка: " + err)) << "\n";
        } else if (choice == "4") {
            std::cout << "Режимы: lsb-zero, lsb-rand, pm1-noise (BMP), desync-crop (BMP), pm1-dither (WAV), strip-eof\n";
            std::string mode = read_line_prompt("Режим атаки: ");
            std::string in_p = read_line_prompt("Входной файл: ");
            std::string out_p = read_line_prompt("Выходной файл: ");
            auto res = run_active_dispatch(mode, in_p, out_p);
            if (res.success) {
                std::cout << "Успех: " << res.attack_name << "\n"
                          << "  Цель: " << res.target_software << "\n"
                          << "  Файл: " << res.output_path << "\n";
                if (res.psnr_db > 0.0) std::cout << "  PSNR = " << res.psnr_db << " дБ, MSE = " << res.mse << "\n";
                if (res.snr_db > 0.0) std::cout << "  SNR  = " << res.snr_db << " дБ\n";
                std::cout << "  " << res.message << "\n";
            } else {
                std::cout << "Ошибка: " << res.message << "\n";
            }
        } else if (choice == "5") {
            std::string act = read_line_prompt("Действие (gen-cover / embed): ");
            std::string err;
            if (act == "gen-cover") {
                std::string fmt = read_line_prompt("Формат (bmp / wav / jpg): ");
                std::string out_p = read_line_prompt("Выходной файл: ");
                bool ok = false;
                if (fmt == "bmp") ok = stego::generate_clean_bmp(out_p, 256, 256, err);
                else if (fmt == "wav") ok = stego::generate_clean_wav(out_p, 1.0, err);
                else if (fmt == "jpg") ok = stego::generate_test_jpeg(out_p, 256, 256, stego::JpegEmbedMode::CLEAN, "", err);
                else err = "Неизвестный формат";
                std::cout << (ok ? ("Создано: " + out_p) : ("Ошибка: " + err)) << "\n";
            } else {
                std::cout << "Методы: seq-lsb, rand-lsb, lsb-match, eof, wav-lsb, jsteg-dct, f5-dct\n";
                std::string m = read_line_prompt("Метод: ");
                std::string cov = read_line_prompt("Чистый контейнер (или '-' для jsteg/f5): ");
                std::string out_p = read_line_prompt("Выходной стего-файл: ");
                std::string sec = read_line_prompt("Секретное сообщение: ");
                std::string fill_s = read_line_prompt("Заполнение % (по умолч. 50): ");
                int fill = fill_s.empty() ? 50 : std::stoi(fill_s);
                if (stego::simulate_embed(m, cov, out_p, sec, fill, "exam_key", err)) {
                    std::cout << "Стегоконтейнер создан: " << out_p << "\n";
                } else {
                    std::cout << "Ошибка: " << err << "\n";
                }
            }
        } else if (choice == "6") {
            std::string dir = read_line_prompt("Каталог стенда (по умолч. ./demo_stand): ");
            if (dir.empty()) dir = "./demo_stand";
            stego::run_full_demo(dir);
        } else {
            std::cout << "Неизвестный пункт меню.\n";
        }
    }
    return 0;
}

} // namespace

int main(int argc, char* argv[]) {
    if (argc < 2) {
        return interactive_menu();
    }

    std::string cmd = argv[1];
    std::string err;

    if (cmd == "-h" || cmd == "--help" || cmd == "help") {
        print_help();
        return 0;
    }

    if (cmd == "analyze" && argc >= 3) {
        stego::AnalysisReport rep;
        if (!stego::analyze_file(argv[2], rep, err)) {
            std::cerr << "Ошибка: " << err << "\n";
            return 1;
        }
        print_report(rep);
        return 0;
    }

    if (cmd == "visual" && argc >= 4) {
        int plane = (argc >= 5) ? std::stoi(argv[4]) : 0;
        if (!stego::generate_lsb_visual_bmp(argv[2], argv[3], plane, err)) {
            std::cerr << "Ошибка: " << err << "\n";
            return 1;
        }
        std::cout << "Визуализация битовой плоскости " << plane << " сохранена в " << argv[3] << "\n";
        return 0;
    }

    if (cmd == "extract-lsb" && argc >= 4) {
        std::size_t max_b = (argc >= 5) ? static_cast<std::size_t>(std::stoull(argv[4])) : 4096;
        if (!stego::extract_lsb_to_file(argv[2], argv[3], max_b, err)) {
            std::cerr << "Ошибка: " << err << "\n";
            return 1;
        }
        std::cout << "Извлечено до " << max_b << " байт LSB в " << argv[3] << "\n";
        return 0;
    }

    if (cmd == "extract-eof" && argc >= 4) {
        if (!stego::extract_eof_to_file(argv[2], argv[3], err)) {
            std::cerr << "Ошибка: " << err << "\n";
            return 1;
        }
        std::cout << "EOF-данные извлечены в " << argv[3] << "\n";
        return 0;
    }

    if (cmd == "attack" && argc >= 5) {
        auto res = run_active_dispatch(argv[2], argv[3], argv[4]);
        if (!res.success) {
            std::cerr << "Ошибка: " << res.message << "\n";
            return 1;
        }
        std::cout << "Атака: " << res.attack_name << "\n"
                  << "Цель:  " << res.target_software << "\n"
                  << "Выход: " << res.output_path << "\n";
        if (res.psnr_db > 0.0) {
            std::cout << "PSNR = " << std::fixed << std::setprecision(2) << res.psnr_db
                      << " дБ, MSE = " << res.mse << "\n";
        }
        if (res.snr_db > 0.0) {
            std::cout << "SNR  = " << std::fixed << std::setprecision(2) << res.snr_db << " дБ\n";
        }
        std::cout << res.message << "\n";
        return 0;
    }

    if (cmd == "gen-cover" && argc >= 4) {
        std::string fmt = argv[2];
        bool ok = false;
        if (fmt == "bmp") ok = stego::generate_clean_bmp(argv[3], 256, 256, err);
        else if (fmt == "wav") ok = stego::generate_clean_wav(argv[3], 1.0, err);
        else if (fmt == "jpg") ok = stego::generate_test_jpeg(argv[3], 256, 256, stego::JpegEmbedMode::CLEAN, "", err);
        else err = "Неизвестный формат: " + fmt;
        if (!ok) {
            std::cerr << "Ошибка: " << err << "\n";
            return 1;
        }
        std::cout << "Чистый контейнер создан: " << argv[3] << "\n";
        return 0;
    }

    if (cmd == "embed" && argc >= 6) {
        int fill = (argc >= 7) ? std::stoi(argv[6]) : 50;
        std::string key = (argc >= 8) ? argv[7] : "exam_key";
        if (!stego::simulate_embed(argv[2], argv[3], argv[4], argv[5], fill, key, err)) {
            std::cerr << "Ошибка: " << err << "\n";
            return 1;
        }
        std::cout << "Стегоконтейнер (" << argv[2] << ") создан: " << argv[4] << "\n";
        return 0;
    }

    if (cmd == "demo") {
        std::string dir = (argc >= 3) ? argv[2] : "./demo_stand";
        return stego::run_full_demo(dir);
    }

    print_help();
    return 1;
}
