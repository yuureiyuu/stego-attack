#pragma once

#include <array>
#include <cstdint>
#include <string>
#include <vector>

namespace stego {

enum class JpegEmbedMode {
    CLEAN,
    JSTEG,
    F5
};

struct JpegInfo {
    int width = 0;
    int height = 0;
    bool is_baseline = false;
    bool is_progressive = false;
    bool dct_decoded = false;
    bool has_lum_qt = false;
    int y_blocks_w = 0;
    int y_blocks_h = 0;
    std::array<int, 64> lum_qt{};
    std::size_t file_size = 0;
    std::size_t eoi_end_offset = 0;
    std::vector<uint8_t> raw_file;
    std::vector<uint8_t> trailing_data;
    std::vector<std::string> metadata_notes;
    std::vector<int16_t> ac_coeffs; // Все квантованные AC DCT-коэффициенты
    std::vector<std::array<int16_t, 64>> y_blocks; // Блоки яркости Y (в зигзаг-порядке)
};

bool load_jpeg(const std::string& path, JpegInfo& out, std::string& err);

/// Калибровка JPEG по методу Фридрих (IDCT -> сдвиг 4x4 px -> FDCT) для атаки на F5.
std::vector<int16_t> compute_calibrated_y_ac(const JpegInfo& jpg);

/// Генерация валидного Baseline JPEG с естественным распределением DCT-коэффициентов
/// и опциональным встраиванием методами JSteg или F5 (для демонстрации атак).
bool generate_test_jpeg(const std::string& path,
                        int width,
                        int height,
                        JpegEmbedMode mode,
                        const std::string& secret,
                        std::string& err);

} // namespace stego
