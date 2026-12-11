CXX      := g++
CXXFLAGS := -std=c++17 -O2 -Wall -Wextra -Wpedantic -Iinclude

SRCS := src/main.cpp src/common.cpp src/bmp.cpp src/wav.cpp src/jpeg.cpp src/attacks.cpp src/simulator.cpp
OBJS := $(SRCS:src/%.cpp=build/%.o)
TARGET := stego_attack

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CXX) $(CXXFLAGS) -o $@ $^

build/%.o: src/%.cpp
	@mkdir -p build
	$(CXX) $(CXXFLAGS) -c $< -o $@

clean:
	rm -rf build $(TARGET)

.PHONY: all clean
