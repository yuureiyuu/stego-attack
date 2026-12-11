# Разбор синтаксиса и архитектуры проекта `StegoAttack` (C++17)

Этот файл поможет быстро повторить все синтаксические конструкции C++17, использованные в проекте, и уверенно объяснить код на экзамене.

---

## 1. Модульная структура: `.hpp` vs `.cpp` и пространства имён

Проект разделён на заголовочные файлы (`include/*.hpp`) и файлы реализации (`src/*.cpp`):
- **`.hpp` (объявления)** — описывают *что* есть в модуле (структуры данных, сигнатуры функций).
- **`.cpp` (реализация)** — содержат *как* это работает.

### `#pragma once`
В начале каждого `.hpp` стоит директива `#pragma once`. Она гарантирует, что компилятор включит файл только один раз при сборке единицы трансляции (защита от повторного определения структур и функций).

### `namespace stego { ... }` и анонимный `namespace { ... }`
- **`namespace stego`** (например, в `include/common.hpp`) объединяет весь код проекта, чтобы имена вроде `Verdict` или `load_bmp` не конфликтовали с системными библиотеками.
- **Анонимный `namespace { ... }`** (в `src/common.cpp`, `src/attacks.cpp`, `src/jpeg.cpp`, `src/simulator.cpp`) делает вспомогательные функции (`read_u16_le`, `f1`, `rs_channel_estimate`, `hash_key` и т.д.) видимыми **только внутри текущего `.cpp`-файла** (современная C++-замена ключевого слова `static` для функций).

---

## 2. Современные типы, `enum class` и структуры

### `enum class Verdict` (`include/common.hpp`)
```cpp
enum class Verdict {
    CLEAN,
    SUSPICIOUS,
    STEGO_DETECTED
};
```
В отличие от обычного `enum`, **`enum class`** не преобразуется неявно в `int` и не засоряет окружающую область видимости. Обращение всегда явное: `Verdict::STEGO_DETECTED`.

### Структуры со значениями по умолчанию (`NSDMI`)
```cpp
struct ChiSquareResult {
    bool valid = false;
    double chi2 = 0.0;
    int df = 0;
    double p_value = 0.0;
    std::vector<std::pair<int, double>> prefix_curve;
};
```
Начиная с C++11/17 поля структур можно инициализировать прямо при объявлении — при создании `ChiSquareResult res;` все числа гарантированно равны `0` или `false`, без мусора из стека.

### Типы фиксированной ширины (`<cstdint>`)
При разборе бинарных форматов (`BMP`, `WAV`, `JPEG`) нельзя полагаться на размер `int` или `long`:
- `uint8_t` — ровно 1 беззнаковый байт (`0..255`), идеальный тип для пикселей и байтовых буферов.
- `int16_t` — ровно 2 байта со знаком (`-32768..32767`), используется для PCM-сэмплов WAV и квантованных DCT-коэффициентов JPEG.
- `uint16_t`, `uint32_t` — беззнаковые 16- и 32-битные целые для заголовков, битовых буферов и seed-значений.
- `std::size_t` — беззнаковый тип для индексов и размеров массивов.
- `std::ptrdiff_t` — знаковый тип для смещений итераторов (например, `data.begin() + static_cast<std::ptrdiff_t>(offset)`).

---

## 3. Безопасные приведения типов и Little/Big-Endian

### `static_cast<T>(expr)`
Используется вместо C-style `(T)expr`, потому что проверяется компилятором на этапе компиляции (например, `static_cast<double>(sum)` перед делением, чтобы не потерять дробную часть).

### Чтение чисел из байтов (без Strict Aliasing UB)
В `src/bmp.cpp`, `src/wav.cpp`, `src/jpeg.cpp` заголовки собираются побайтово сдвигами:
```cpp
uint16_t read_u16_le(const uint8_t* p) {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}
```
- **Little-Endian (LE)** в BMP и WAV: младший байт идёт первым (`p[0]`).
- **Big-Endian (BE)** в JPEG: старший байт идёт первым (`(p[0] << 8) | p[1]`).
- Для чтения знаковых целых (`int32_t`, `int16_t`) используется `std::memcpy(&s, &u, sizeof(s))` — это единственный стандартный способ в C++ без Undefined Behavior.

---

## 4. Контейнеры STL и Structured Bindings (C++17)

- **`std::vector<T>`** — динамический массив в куче (`std::vector<uint8_t>` для файлов и пикселей). Методы `.reserve(n)` заранее выделяет память без лишних переаллокаций, `.resize(n)` задаёт размер, `.assign(begin, end)` копирует диапазон.
- **`std::array<T, N>`** — фиксированный массив на стеке (например, `std::array<int, 64>` для блока DCT 8×8 или `std::array<std::size_t, 256>` для гистограммы байт). Работает быстрее `vector`, так как не обращается к куче.
- **`std::map<int, std::size_t>`** — красно-чёрное дерево «ключ → значение», используется в `src/attacks.cpp` для подсчёта гистограммы отрицательных и положительных DCT-коэффициентов.
- **`std::pair` и `std::tuple` + Structured Bindings (C++17)**:
```cpp
auto [chi2, df] = compute_pov_chi2_slice(bytes, count);
```
Функция возвращает пару `{chi2, active_pairs}`, а `auto [chi2, df]` в C++17 сразу распаковывает её в две локальные переменные. То же самое в цикле по `eval_jsteg_prefix`: `auto [c2, df, pv] = eval_jsteg_prefix(lim);`.

---

## 5. Битовые операции и битовые потоки (основа LSB и JPEG)

### Манипуляции с младшим битом (LSB)
- **Чтение LSB:** `byte & 1u` (возвращает `0` или `1`).
- **Обнуление LSB:** `byte & 0xFEu` (`0xFE` = `11111110` в двоичном виде).
- **Запись бита `b` (`0` или `1`):** `(byte & 0xFEu) | static_cast<uint8_t>(b)`.
- **Инверсия LSB (`F_1` в RS-анализе):** `x ^ 1` (исключающее ИЛИ меняет `2k <-> 2k+1`).
- **Сдвинутая инверсия (`F_{-1}` в RS-анализе):** `((x + 1) ^ 1) - 1` (меняет `2k-1 <-> 2k`).
- **Сборка байта из 8 бит (MSB-first):**
```cpp
uint8_t byte = 0;
for (int b = 0; b < 8; ++b) {
    byte = static_cast<uint8_t>((byte << 1) | (src[i * 8 + b] & 1u));
}
```
- **Разбор байта на 8 бит:** `(ch >> b) & 1` при `b` от `7` до `0`.

### `BitReader` и `BitWriter` в `src/jpeg.cpp`
JPEG кодирует коэффициенты Хаффмана потоком **переменной длины в битах** (не кратным 8 битам), поэтому:
- `BitReader` держит накопитель `uint32_t bit_buf` и счётчик `int bit_cnt`, подчитывая по байту и обрабатывая **byte stuffing** (`0xFF 0x00` превращается в обычный байт `0xFF`, а любой другой `0xFF <marker>` сигнализирует о маркере конца скана или `RSTm`).
- `BitWriter` делает обратную операцию: накапливает 8 бит и при записи `0xFF` автоматически добавляет `0x00`.

---

## 6. Лямбда-функции и стандартные алгоритмы (`<algorithm>`, `<numeric>`)

### Лямбда-выражения
В `src/attacks.cpp` (внутри `analyze_jpeg_report`):
```cpp
auto eval_jsteg_prefix = [&](std::size_t limit) -> std::tuple<double, int, double> {
    ...
};
```
- `[&]` — захват всех внешних локальных переменных (включая `jpg`) по ссылке.
- `(std::size_t limit)` — список параметров.
- `-> std::tuple<...>` — явное указание возвращаемого типа.

### Полезные алгоритмы STL в проекте
- `std::clamp(val, lo, hi)` *(C++17)* — ограничивает значение диапазоном `[lo, hi]` (чтобы не выйти за `0..255` или `0.0..1.0`).
- `std::search(begin1, end1, begin2, end2)` — поиск подпоследовательности байт (поиск сигнатур `PK\x03\x04`, `%PDF-`, `OPENSTEGO` в `scan_signatures`).
- `std::iota(order.begin(), order.end(), 0)` — заполняет вектор индексами `0, 1, 2, ..., N-1` перед случайной перестановкой в `rand-lsb` / `lsb-match`.
- `std::shuffle(order.begin(), order.end(), rng)` — крипто-равномерное перемешивание (алгоритм Фишера–Йейтса) с помощью `std::mt19937`.
- `std::lround(val)` — математически корректное округление `double` к целому.

---

## 7. Генератор случайных чисел (`<random>`)

Вместо устаревшего `rand()` используется Вихрь Мерсенна:
```cpp
std::mt19937 rng(seed);
std::uniform_int_distribution<int> bit_dist(0, 1);
std::normal_distribution<double> noise(0.0, 2.2);
```
При одинаковом `seed` (или ключе, хешированном через FNV-1a в `hash_key` в `src/simulator.cpp`) последовательность полностью воспроизводима.

---

## 8. Работа с файлами (`<fstream>`) и `std::filesystem` (C++17)

### Бинарное чтение файла целиком (`src/common.cpp`)
```cpp
std::ifstream ifs(path, std::ios::binary | std::ios::ate);
std::streamsize sz = ifs.tellg();
ifs.seekg(0, std::ios::beg);
out.resize(static_cast<std::size_t>(sz));
ifs.read(reinterpret_cast<char*>(out.data()), sz);
```
- `std::ios::binary` отключает текстовое преобразование `\r\n`.
- `std::ios::ate` (at end) сразу ставит курсор в конец, чтобы через `tellg()` узнать размер файла.
- `reinterpret_cast<char*>(...)` нужен, так как `istream::read` принимает `char*`, а у нас `uint8_t*`.

### `std::filesystem` (`src/main.cpp`, `src/simulator.cpp`)
- `std::filesystem::create_directories(out_dir, ec)` — создаёт папку стенда без выброса исключений (используя `std::error_code ec`).
- `std::filesystem::path(f).filename().string()` — извлекает имя файла из полного пути.
- `std::filesystem::path(path).extension().string()` — извлекает расширение (`.bmp`, `.jpg`, `.wav`).

---

## 9. Как устроен `Makefile`

```makefile
CXX      := g++
CXXFLAGS := -std=c++17 -O2 -Wall -Wextra -Wpedantic -Iinclude

SRCS := src/main.cpp src/common.cpp ...
OBJS := $(SRCS:src/%.cpp=build/%.o)
```
- `$(SRCS:src/%.cpp=build/%.o)` — подстановка шаблона: каждый `src/foo.cpp` компилируется в объектный файл `build/foo.o`.
- `-Iinclude` добавляет папку `include` в пути поиска `#include "..."`.
- `-O2` включает оптимизацию (важно для быстрого DCT/IDCT при калибровке JPEG).
- `-Wall -Wextra -Wpedantic` включают строгие предупреждения компилятора (проект собирается с 0 предупреждений).
- Цель `$(TARGET): $(OBJS)` с помощью `$@` (цель `stego_attack`) и `$^` (все `.o` файлы) линкует программу в один исполняемый файл.
