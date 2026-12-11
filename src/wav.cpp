#include "wav.hpp"
#include "common.hpp"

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

int16_t read_i16_le(const uint8_t* p) {
    uint16_t u = read_u16_le(p);
    int16_t s = 0;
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

bool load_wav(const std::string& path, WavAudio& out, std::string& err) {
    out = WavAudio{};
    if (!read_file_bytes(path, out.raw_file, err)) {
        return false;
    }
    out.file_size = out.raw_file.size();
    if (out.file_size < 44) {
        err = "Файл слишком мал для WAV (< 44 байт)";
        return false;
    }

    const uint8_t* d = out.raw_file.data();
    if (std::memcmp(d, "RIFF", 4) != 0 || std::memcmp(d + 8, "WAVE", 4) != 0) {
        err = "Отсутствует заголовок RIFF/WAVE";
        return false;
    }

    uint32_t riff_size = read_u32_le(d + 4);
    out.expected_size = static_cast<std::size_t>(riff_size) + 8;

    bool found_fmt = false;
    bool found_data = false;
    uint16_t audio_format = 0;

    std::size_t pos = 12;
    std::size_t logical_end = 12;
    while (pos + 8 <= out.file_size) {
        uint32_t chunk_size = read_u32_le(d + pos + 4);
        std::size_t payload_pos = pos + 8;
        if (payload_pos + chunk_size > out.file_size) {
            break;
        }
        if (std::memcmp(d + pos, "fmt ", 4) == 0 && chunk_size >= 16) {
            audio_format = read_u16_le(d + payload_pos);
            out.channels = read_u16_le(d + payload_pos + 2);
            out.sample_rate = read_u32_le(d + payload_pos + 4);
            out.bits_per_sample = read_u16_le(d + payload_pos + 14);
            found_fmt = true;
        } else if (std::memcmp(d + pos, "data", 4) == 0) {
            out.data_offset = payload_pos;
            out.data_bytes = chunk_size;
            found_data = true;
        }
        std::size_t padded = static_cast<std::size_t>(chunk_size) + (chunk_size & 1u);
        pos = payload_pos + padded;
        logical_end = std::max(logical_end, pos);
    }

    if (!found_fmt || !found_data) {
        err = "В WAV-файле не найдены обязательные чанки 'fmt ' или 'data'";
        return false;
    }
    if (audio_format != 1 || out.bits_per_sample != 16) {
        err = "Поддерживается только несжатый PCM 16-bit WAV (audio_format=1, bits=" +
              std::to_string(out.bits_per_sample) + ")";
        return false;
    }

    std::size_t sample_count = out.data_bytes / 2;
    out.samples.resize(sample_count);
    for (std::size_t i = 0; i < sample_count; ++i) {
        out.samples[i] = read_i16_le(d + out.data_offset + i * 2);
    }

    std::size_t container_end = std::min(out.expected_size, logical_end);
    if (container_end > out.file_size) {
        container_end = logical_end;
    }
    out.expected_size = container_end;
    if (out.file_size > container_end) {
        out.trailing_data.assign(
            out.raw_file.begin() + static_cast<std::ptrdiff_t>(container_end),
            out.raw_file.end());
    }

    return true;
}

bool save_wav_16(const std::string& path, uint16_t channels, uint32_t sample_rate,
                 const std::vector<int16_t>& samples, std::string& err) {
    if (channels == 0 || sample_rate == 0) {
        err = "Некорректные параметры WAV";
        return false;
    }

    std::size_t data_bytes = samples.size() * 2;
    std::vector<uint8_t> out(44 + data_bytes, 0);

    std::memcpy(out.data(), "RIFF", 4);
    write_u32_le(out, 4, static_cast<uint32_t>(36 + data_bytes));
    std::memcpy(out.data() + 8, "WAVE", 4);
    std::memcpy(out.data() + 12, "fmt ", 4);
    write_u32_le(out, 16, 16);
    write_u16_le(out, 20, 1); // PCM
    write_u16_le(out, 22, channels);
    write_u32_le(out, 24, sample_rate);
    uint32_t byte_rate = sample_rate * channels * 2;
    write_u32_le(out, 28, byte_rate);
    write_u16_le(out, 32, static_cast<uint16_t>(channels * 2));
    write_u16_le(out, 34, 16);
    std::memcpy(out.data() + 36, "data", 4);
    write_u32_le(out, 40, static_cast<uint32_t>(data_bytes));

    for (std::size_t i = 0; i < samples.size(); ++i) {
        uint16_t u = 0;
        std::memcpy(&u, &samples[i], sizeof(u));
        write_u16_le(out, 44 + i * 2, u);
    }

    return write_file_bytes(path, out, err);
}

} // namespace stego
