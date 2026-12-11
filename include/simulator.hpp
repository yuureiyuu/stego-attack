#pragma once

#include <cstdint>
#include <string>

namespace stego {

/// Генерация эталонного чистого BMP 24-bit с естественным распределением градиентов.
bool generate_clean_bmp(const std::string& path, int width, int height, std::string& err);

/// Генерация эталонного чистого WAV PCM 16-bit (многочастотный аудиосигнал).
bool generate_clean_wav(const std::string& path, double duration_sec, std::string& err);

/// Встраивание сообщения эмуляцией методов существующего стего-ПО:
/// method:
///   "seq-lsb"   — последовательное LSB (Stegano, базовый OpenStego)
///   "rand-lsb"  — псевдослучайное LSB по ключу (OpenStego RandomLSB, S-Tools)
///   "lsb-match" — +-1 LSB-matching (более скрытный метод)
///   "eof"       — дописывание в конец файла (File Binder / EOF Append)
///   "wav-lsb"   — последовательное LSB в PCM WAV (DeepSound, SilentEye Audio)
///   "jsteg-dct" — генерация JPEG с JSteg-встраиванием в AC DCT
///   "f5-dct"    — генерация JPEG с F5-встраиванием (shrinkage) в AC DCT
bool simulate_embed(const std::string& method,
                    const std::string& cover_path,
                    const std::string& out_path,
                    const std::string& secret,
                    int fill_percent,
                    const std::string& key,
                    std::string& err);

/// Проверка выживаемости последовательного LSB-сообщения (доля совпавших бит).
double measure_seq_lsb_bit_accuracy(const std::string& bmp_path, const std::string& expected_secret);

/// Запуск полного стенда демонстрации атак (создаёт файлы в out_dir и печатает сводную таблицу).
int run_full_demo(const std::string& out_dir);

} // namespace stego
