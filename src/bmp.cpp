#include "bmp.hpp"
#include "common.hpp"

#include <algorithm>
#include <cmath>
#include <cstring>

namespace stego {

namespace {

uint16_t read_u16_le(const uint8_t* p) {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

uint32_t read_u32_le(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

int32_t read_i32_le(const uint8_t* p) {
    uint32_t u = read_u32_le(p);
    int32_t s = 0;
    std::memcpy(&s, &u, sizeof(s));
    return s;
}

void write_u16_le(std::vector<uint8_t>& buf, std::size_t off, uint16_t v) {
    buf[off] = static_cast<uint8_t>(v & 0xFF);
    buf[off + 1] = static_cast<uint8_t>((v >> 8) & 0xFF);
}

void write_u32_le(std::vector<uint8_t>& buf, std::size_t off, uint32_t v) {
    buf[off] = static_cast<uint8_t>(v & 0xFF);
    buf[off + 1] = static_cast<uint8_t>((v >> 8) & 0xFF);
    buf[off + 2] = static_cast<uint8_t>((v >> 16) & 0xFF);
    buf[off + 3] = static_cast<uint8_t>((v >> 24) & 0xFF);
}

} // namespace

bool load_bmp(const std::string& path, BmpImage& out, std::string& err) {
    out = BmpImage{};
    if (!read_file_bytes(path, out.raw_file, err)) {
        return false;
    }
    out.file_size = out.raw_file.size();
    if (out.file_size < 54) {
        err = "Файл слишком мал для заголовка BMP (< 54 байт)";
        return false;
    }
    if (out.raw_file[0] != 'B' || out.raw_file[1] != 'M') {
        err = "Отсутствует сигнатура 'BM' в начале файла";
        return false;
    }

    uint32_t declared_file_size = read_u32_le(out.raw_file.data() + 2);
    out.data_offset = read_u32_le(out.raw_file.data() + 10);
    uint32_t dib_size = read_u32_le(out.raw_file.data() + 14);
    if (dib_size < 40) {
        err = "Неподдерживаемый DIB-заголовок BMP";
        return false;
    }

    int32_t w = read_i32_le(out.raw_file.data() + 18);
    int32_t h_raw = read_i32_le(out.raw_file.data() + 22);
    uint16_t planes = read_u16_le(out.raw_file.data() + 26);
    uint16_t bpp = read_u16_le(out.raw_file.data() + 28);
    uint32_t compression = read_u32_le(out.raw_file.data() + 30);

    if (w <= 0 || h_raw == 0 || planes != 1) {
        err = "Некорректные размеры или плоскости BMP";
        return false;
    }
    if (bpp != 24 && bpp != 32) {
        err = "Поддерживаются только несжатые BMP 24-bit или 32-bit (получено " +
              std::to_string(bpp) + "-bit)";
        return false;
    }
    if (compression != 0 && !(bpp == 32 && compression == 3)) {
        err = "Сжатые BMP (RLE/JPEG/PNG) не поддерживаются";
        return false;
    }

    out.width = w;
    out.top_down = (h_raw < 0);
    out.height = (h_raw < 0) ? -h_raw : h_raw;
    out.bpp = bpp;

    std::size_t bytes_per_pixel = static_cast<std::size_t>(bpp / 8);
    std::size_t row_raw = static_cast<std::size_t>(out.width) * bytes_per_pixel;
    std::size_t row_stride = (row_raw + 3) & ~std::size_t(3);
    std::size_t pixel_array_size = row_stride * static_cast<std::size_t>(out.height);

    if (out.data_offset > out.file_size ||
        pixel_array_size > out.file_size - out.data_offset) {
        err = "Повреждённый BMP: пиксельный массив выходит за границы файла";
        return false;
    }

    out.expected_size = std::max<std::size_t>(
        static_cast<std::size_t>(out.data_offset) + pixel_array_size,
        static_cast<std::size_t>(declared_file_size));
    // Если declared_file_size сам завышен или соответствует пиксельному массиву,
    // реальным концом изображения считаем data_offset + pixel_array_size.
    std::size_t logical_end = static_cast<std::size_t>(out.data_offset) + pixel_array_size;
    out.expected_size = logical_end;
    if (out.file_size > logical_end) {
        out.trailing_data.assign(
            out.raw_file.begin() + static_cast<std::ptrdiff_t>(logical_end),
            out.raw_file.end());
    }

    out.rgb.resize(static_cast<std::size_t>(out.width) * static_cast<std::size_t>(out.height) * 3);
    for (int y = 0; y < out.height; ++y) {
        int src_row = out.top_down ? y : (out.height - 1 - y);
        std::size_t src_off = static_cast<std::size_t>(out.data_offset) +
                              static_cast<std::size_t>(src_row) * row_stride;
        std::size_t dst_off = static_cast<std::size_t>(y) * static_cast<std::size_t>(out.width) * 3;
        for (int x = 0; x < out.width; ++x) {
            const uint8_t* p = out.raw_file.data() + src_off + static_cast<std::size_t>(x) * bytes_per_pixel;
            // В BMP порядок байт B, G, R (, A)
            out.rgb[dst_off + static_cast<std::size_t>(x) * 3 + 0] = p[2];
            out.rgb[dst_off + static_cast<std::size_t>(x) * 3 + 1] = p[1];
            out.rgb[dst_off + static_cast<std::size_t>(x) * 3 + 2] = p[0];
        }
    }

    return true;
}

bool save_bmp_24(const std::string& path, int width, int height,
                 const std::vector<uint8_t>& rgb, std::string& err) {
    if (width <= 0 || height <= 0 ||
        rgb.size() < static_cast<std::size_t>(width) * static_cast<std::size_t>(height) * 3) {
        err = "Некорректные параметры буфера при сохранении BMP";
        return false;
    }

    std::size_t row_raw = static_cast<std::size_t>(width) * 3;
    std::size_t row_stride = (row_raw + 3) & ~std::size_t(3);
    std::size_t pixel_bytes = row_stride * static_cast<std::size_t>(height);
    std::size_t total_size = 54 + pixel_bytes;

    std::vector<uint8_t> out(total_size, 0);
    out[0] = 'B';
    out[1] = 'M';
    write_u32_le(out, 2, static_cast<uint32_t>(total_size));
    write_u32_le(out, 10, 54);
    write_u32_le(out, 14, 40); // BITMAPINFOHEADER
    write_u32_le(out, 18, static_cast<uint32_t>(width));
    write_u32_le(out, 22, static_cast<uint32_t>(height));
    write_u16_le(out, 26, 1);
    write_u16_le(out, 28, 24);
    write_u32_le(out, 30, 0);
    write_u32_le(out, 34, static_cast<uint32_t>(pixel_bytes));
    write_u32_le(out, 38, 2835);
    write_u32_le(out, 42, 2835);

    for (int y = 0; y < height; ++y) {
        int dst_row = height - 1 - y; // bottom-up стандарт
        std::size_t dst_off = 54 + static_cast<std::size_t>(dst_row) * row_stride;
        std::size_t src_off = static_cast<std::size_t>(y) * static_cast<std::size_t>(width) * 3;
        for (int x = 0; x < width; ++x) {
            out[dst_off + static_cast<std::size_t>(x) * 3 + 0] =
                rgb[src_off + static_cast<std::size_t>(x) * 3 + 2];
            out[dst_off + static_cast<std::size_t>(x) * 3 + 1] =
                rgb[src_off + static_cast<std::size_t>(x) * 3 + 1];
            out[dst_off + static_cast<std::size_t>(x) * 3 + 2] =
                rgb[src_off + static_cast<std::size_t>(x) * 3 + 0];
        }
    }

    return write_file_bytes(path, out, err);
}

} // namespace stego
