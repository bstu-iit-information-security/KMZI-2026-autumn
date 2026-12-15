CXX ?= g++
CXXFLAGS ?= -std=c++17 -O2 -Wall -Wextra -Iinclude

SRCS := src/gf8.cpp src/aes128.cpp src/gcm.cpp src/main.cpp
HDRS := include/gf8.hpp include/aes128.hpp include/gcm.hpp

.PHONY: all clean run

all: lab1

lab1: $(SRCS) $(HDRS)
	$(CXX) $(CXXFLAGS) -o $@ $(SRCS)

run: lab1
	./lab1

clean:
	rm -f lab1 lab1.exe
