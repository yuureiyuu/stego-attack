#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace stego {

/// Итоговый вердикт пассивной атаки (стегоанализа).
enum class Verdict {
    CLEAN,          // Признаков встраивания не обнаружено
    SUSPICIOUS,     // Подозрительные статистические/структурные аномалии
    STEGO_DETECTED  // Высокая вероятность наличия встроенных данных
};

/// Описание найденной сигнатуры или текстового фрагмента в извлечённом потоке.
struct SignatureMatch {
    std::string name;
    std::size_t offset = 0;
    std::string preview;
};

/// Результат $\chi^2$-атаки (Westfeld & Pfitzmann).
struct ChiSquareResult {
    bool valid = false;
    double chi2 = 0.0;
    int df = 0;
    double p_value = 0.0;              // p близко к 1.0 -> пары PoV выровнены (стего)
    double estimated_fill_ratio = 0.0; // Оценка доли заполненного префикса (0..1)
    std::vector<std::pair<int, double>> prefix_curve; // (% префикса, p-value)
};

/// Результат RS-стегоанализа (Fridrich et al., 2001).
struct RSResult {
    bool valid = false;
    double r_est = 0.0;
    double g_est = 0.0;
    double b_est = 0.0;
    double avg_est = 0.0; // Средняя оценка заполнения [0..1]
};

/// Результат Sample Pairs Analysis (Dumitrescu et al., 2003).
struct SPAResult {
    bool valid = false;
    double r_est = 0.0;
    double g_est = 0.0;
    double b_est = 0.0;
    double avg_est = 0.0;
};

/// Результат структурной / EOF-атаки.
struct StructuralResult {
    std::size_t file_size = 0;
    std::size_t expected_size = 0;
    std::size_t trailing_bytes = 0;
    std::vector<uint8_t> trailing_data;
    std::vector<std::string> metadata_notes;
    std::vector<SignatureMatch> signatures;
};

/// Результат извлечения последовательного LSB-потока.
struct LSBExtractResult {
    std::vector<uint8_t> raw_bytes;
    double lsb_entropy = 0.0;
    std::string printable_preview;
    std::vector<SignatureMatch> signatures;
};

/// Результат JPEG DCT-атак (JSteg / F5).
struct JpegDctResult {
    bool decoded = false;
    bool is_progressive = false;
    int width = 0;
    int height = 0;
    std::size_t total_ac_coeffs = 0;
    std::size_t nonzero_ac_coeffs = 0;
    double jsteg_chi2 = 0.0;
    int jsteg_df = 0;
    double jsteg_pvalue = 0.0;
    double jsteg_max_prefix_p = 0.0;  // Макс. p-value по префиксам (20..100%)
    double f5_zero_ratio = 0.0;       // Доля нулей среди всех AC-коэффициентов
    double f5_one_to_two_ratio = 0.0; // h(±1) / h(±2)
    double f5_cal_beta1 = 1.0;        // Отношение h(±1) к калиброванной оценке h_cal(±1)
    double f5_cal_nz_ratio = 1.0;     // Отношение ненулевых AC/блок к калиброванной оценке
    double f5_score = 0.0;            // Интегральный индикатор F5-аномалии
    std::vector<std::pair<int, std::size_t>> histogram; // Значение [-6..6] -> кол-во
    std::string note;
};

/// Сводный отчёт анализа файла.
struct AnalysisReport {
    std::string file_path;
    std::string format; // "BMP", "JPEG", "WAV", "UNKNOWN"
    Verdict verdict = Verdict::CLEAN;
    std::string suspected_software;
    std::string summary;

    ChiSquareResult chi2;
    RSResult rs;
    SPAResult spa;
    StructuralResult structural;
    LSBExtractResult lsb_extract;
    JpegDctResult jpeg_dct;
};

/// Результат активной разрушающей атаки.
struct ActiveAttackResult {
    bool success = false;
    std::string attack_name;
    std::string target_software;
    std::string output_path;
    double mse = 0.0;
    double psnr_db = 0.0;
    double snr_db = 0.0;
    std::size_t modified_units = 0;
    std::size_t total_units = 0;
    std::string message;
};

/// Преобразование вердикта в строку на русском.
std::string verdict_to_string(Verdict v);

/// Верхняя регуляризованная неполная гамма-функция Q(a, x) = p-value для chi^2.
double chi2_p_value(double chi2, int df);

/// Вычисление chi^2 (тест пар значений PoV 2k / 2k+1) по массиву байт.
ChiSquareResult run_byte_chi2(const std::vector<uint8_t>& bytes, int step_percent = 10);

/// Энтропия Шеннона (бит на байт, 0..8).
double shannon_entropy(const std::vector<uint8_t>& data, std::size_t max_len = 65536);

/// Поиск известных файловых сигнатур (ZIP, PNG, PDF, OpenStego и др.) и читаемых строк.
std::vector<SignatureMatch> scan_signatures(const std::vector<uint8_t>& data);

/// Извлечение печатного текста из начала байтового буфера.
std::string extract_printable_preview(const std::vector<uint8_t>& data, std::size_t max_chars = 160);

/// Вычисление MSE и PSNR для 8-битных данных.
void compute_mse_psnr(const std::vector<uint8_t>& orig,
                      const std::vector<uint8_t>& mod,
                      double& mse_out,
                      double& psnr_out);

/// Вычисление SNR (дБ) для 16-битных аудиосэмплов.
double compute_audio_snr(const std::vector<int16_t>& orig,
                         const std::vector<int16_t>& mod);

/// Чтение произвольного файла в байтовый вектор.
bool read_file_bytes(const std::string& path, std::vector<uint8_t>& out, std::string& err);

/// Запись байтового вектора в файл.
bool write_file_bytes(const std::string& path, const std::vector<uint8_t>& data, std::string& err);

} // namespace stego
