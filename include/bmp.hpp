#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace stego {

struct BmpImage {
    int width = 0;
    int height = 0;
    int bpp = 24;
    bool top_down = false;
    std::uint32_t data_offset = 54;
    std::size_t file_size = 0;
    std::size_t expected_size = 0;
    std::vector<uint8_t> raw_file;     // Исходные байты файла
    std::vector<uint8_t> rgb;          // Плоский массив R, G, B (top-to-bottom, 3 байта/пиксель)
    std::vector<uint8_t> trailing_data; // Байты после ожидаемого конца BMP
};

bool load_bmp(const std::string& path, BmpImage& out, std::string& err);
bool save_bmp_24(const std::string& path, int width, int height,
                 const std::vector<uint8_t>& rgb, std::string& err);

} // namespace stego
