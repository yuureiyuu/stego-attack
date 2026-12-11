#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace stego {

struct WavAudio {
    uint16_t channels = 1;
    uint32_t sample_rate = 44100;
    uint16_t bits_per_sample = 16;
    std::size_t file_size = 0;
    std::size_t expected_size = 0;
    std::size_t data_offset = 0;
    std::size_t data_bytes = 0;
    std::vector<uint8_t> raw_file;
    std::vector<int16_t> samples;       // Чередующиеся PCM-сэмплы (16-bit signed)
    std::vector<uint8_t> trailing_data; // Хвост за пределами RIFF-контейнера
};

bool load_wav(const std::string& path, WavAudio& out, std::string& err);
bool save_wav_16(const std::string& path, uint16_t channels, uint32_t sample_rate,
                 const std::vector<int16_t>& samples, std::string& err);

} // namespace stego
