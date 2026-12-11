# StegoAttack

Лёгкое консольное C++17-приложение без внешних зависимостей для реализации пассивных и активных атак на методы встраивания информации в существующем стеганографическом ПО.

## Сборка

```bash
make
```

После сборки создаётся один нативный бинарный файл `./stego_attack` (~210 КБ).

## Соответствие атак и целевого стего-ПО

| Целевое ПО / метод | Реализованные атаки в `StegoAttack` |
|---|---|
| **Stegano / базовый OpenStego** (последовательный LSB) | Тест $\chi^2$ (Вестфельд–Пфицман, 1999) с кривой префиксов, визуализация битовой плоскости, извлечение LSB-потока и поиск сигнатур, активное обнуление/рандомизация LSB |
| **OpenStego RandomLSB / S-Tools / Hide4PGP** (PRNG-разброс LSB) | Структурный **RS-стегоанализ** (Fridrich et al., 2001), **SPA** (Dumitrescu et al., 2003), активный микрошум $\pm 1$ и атака рассинхронизации `desync-crop` |
| **LSB-Matching ($\pm 1$)** | Активная атака `pm1-noise` (разрушение встроенного сообщения при сохранении PSNR > 48 дБ) |
| **JSteg** (последовательное LSB в AC DCT JPEG) | Нативный парсер Baseline JPEG (`SOF0`/`DHT`/`SOS`) + $\chi^2$-атака на пары ненулевых квантованных AC-коэффициентов |
| **F5 / OutGuess** (матричное встраивание со shrinkage в DCT) | **Калибровочная атака Фридрих** (IDCT $\to$ сдвиг 4×4 px $\to$ повторный FDCT) для оценки потерь коэффициентов $\pm 1$ и ненулевых AC |
| **DeepSound / SilentEye Audio** (PCM 16-bit WAV LSB) | Тест $\chi^2$ по младшему байту PCM, извлечение LSB-потока, активный $\pm 1$ дизеринг (`pm1-dither`) с сохранением высокого SNR |
| **EOF Append / File Binders** | Структурная проверка размеров контейнеров BMP / RIFF WAV / маркера `EOI (FF D9)` в JPEG, извлечение и удаление хвоста (`extract-eof`, `strip-eof`) |

## Команды

- `./stego_attack` — запуск интерактивного меню
- `./stego_attack demo [каталог=./demo_stand]` — полный демонстрационный стенд (генерация чистых и стего-контейнеров, прогон всех пассивных и активных атак)
- `./stego_attack analyze <файл>` — комплексная пассивная атака (`BMP`, `JPEG`, `WAV`)
- `./stego_attack visual <in.bmp> <out_vis.bmp> [бит=0]` — визуализация битовой плоскости
- `./stego_attack extract-lsb <in.bmp|wav> <out.bin> [max_bytes]` — извлечение LSB-потока
- `./stego_attack extract-eof <файл> <out.bin>` — извлечение скрытого хвоста после EOF
- `./stego_attack attack <режим> <вход> <выход>` — активная атака (`lsb-zero`, `lsb-rand`, `pm1-noise`, `desync-crop`, `pm1-dither`, `strip-eof`)
- `./stego_attack gen-cover <bmp|wav|jpg> <выход>` — генерация чистого эталонного контейнера
- `./stego_attack embed <метод> <cover> <out> <текст> [fill%] [ключ]` — симуляция встраивания (`seq-lsb`, `rand-lsb`, `lsb-match`, `eof`, `wav-lsb`, `jsteg-dct`, `f5-dct`)

## Использование

  Перейдите в папку проекта (при необходимости пересоберите через make):

    cd /home/yuu/Documents/cplusplus/exexex
    make

  #### 1. Интерактивное меню (простой режим без аргументов)

    ./stego_attack

  Откроется меню с выбором от 1 до 6 (анализ файла, визуализация LSB, извлечение данных, активная атака, эмулятор
  встраивания, запуск демо-стенда).

  #### 2. Быстрая демонстрация всех атак одной командой (удобно на экзамене)

    ./stego_attack demo ./demo_stand

  Создаст в ./demo_stand чистые контейнеры и стегоконтейнеры (seq-lsb, OpenStego RandomLSB, EOF, JSteg, F5, DeepSound WAV
  LSB), выведет сводную таблицу детекта, проведёт активные атаки и сохранит картинку визуальной атаки
  05_visual_attack_seq.bmp.

  #### 3. Пассивная атака (стегоанализ конкретного файла)

    ./stego_attack analyze путь_к_файлу.bmp   # BMP, JPEG или WAV

  Определяет формат по сигнатуре и запускает подходящие атаки (χ² с кривой префиксов, RS, SPA, JPEG DCT JSteg/F5-
  калибровка, поиск сигнатур в LSB и анализ хвоста после EOF).

  #### 4. Визуальная атака битовой плоскости (для BMP)

    ./stego_attack visual input.bmp visual_lsb.bmp 0

  Где 0 — номер битовой плоскости (0 = младший бит LSB). Пиксели с 1 окрашиваются в белый, с 0 — в чёрный.

  #### 5. Извлечение скрытых данных

    ./stego_attack extract-lsb stego.bmp out.bin 4096   # сырой LSB-поток (BMP/WAV)
    ./stego_attack extract-eof stego.jpg eof.bin        # данные после EOF (BMP/JPEG/WAV)
  #### 6. Активные разрушающие атаки

    ./stego_attack attack lsb-zero stego.bmp clean.bmp     # обнулить младший бит
    ./stego_attack attack lsb-rand stego.bmp clean.bmp     # перезаписать LSB шумом
    ./stego_attack attack pm1-noise stego.bmp clean.bmp    # микрошум +-1 (ломает и LSB-matching)
    ./stego_attack attack desync-crop stego.bmp clean.bmp  # сдвиг/обрезка 1 px (рассинхронизация PRNG)
    ./stego_attack attack pm1-dither stego.wav clean.wav   # аудио-дизеринг +-1 для WAV
    ./stego_attack attack strip-eof stego.jpg clean.jpg    # удаление хвоста после EOI/EOF
  #### 7. Эмулятор методов существующего ПО (для самостоятельных экспериментов)

    ./stego_attack gen-cover bmp cover.bmp
    ./stego_attack embed rand-lsb cover.bmp stego.bmp "Secret_Message" 50 mykey
    ./stego_attack analyze stego.bmp
  Доступные методы для embed: seq-lsb, rand-lsb, lsb-match, eof, wav-lsb, jsteg-dct, f5-dct (для jsteg-dct и f5-dct
  входной cover может быть -, т.к. JPEG генерируется с нуля).
