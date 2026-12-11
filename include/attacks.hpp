#pragma once

#include "common.hpp"

#include <cstdint>
#include <string>

namespace stego {

/// Комплексная пассивная атака (стегоанализ) с автоопределением формата.
bool analyze_file(const std::string& path, AnalysisReport& report, std::string& err);

/// Визуальная атака (сохранение усиленной LSB-плоскости в BMP 24-bit).
bool generate_lsb_visual_bmp(const std::string& in_bmp,
                               const std::string& out_bmp,
                               int bit_plane,
                               std::string& err);

/// Извлечение сырого LSB-потока из BMP или WAV в файл.
bool extract_lsb_to_file(const std::string& in_path,
                         const std::string& out_bin,
                         std::size_t max_bytes,
                         std::string& err);

/// Извлечение данных, дописанных за конец контейнера (EOF attack).
bool extract_eof_to_file(const std::string& in_path,
                         const std::string& out_bin,
                         std::string& err);

/// Активные (разрушающие) атаки на пространственные методы (BMP):
/// mode: "lsb-zero", "lsb-rand", "pm1-noise", "desync-crop", "strip-eof"
ActiveAttackResult active_attack_bmp(const std::string& in_path,
                                     const std::string& out_path,
                                     const std::string& mode,
                                     uint32_t seed = 1337u);

/// Активная атака на аудио-методы (WAV 16-bit PCM):
/// mode: "lsb-zero", "pm1-dither", "strip-eof"
ActiveAttackResult active_attack_wav(const std::string& in_path,
                                     const std::string& out_path,
                                     const std::string& mode,
                                     uint32_t seed = 1337u);

/// Активная атака на EOF-встраивание в JPEG: удаление хвоста после FF D9.
ActiveAttackResult active_attack_jpeg_strip_eof(const std::string& in_path,
                                                const std::string& out_path);

} // namespace stego
