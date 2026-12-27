CXX ?= g++
CXXFLAGS ?= -O2 -std=c++17 -Wall -Wextra -Wpedantic -Wshadow -Wconversion
SOURCES = main.cpp keygen.cpp rsa.cpp sha384.cpp oaep.cpp tests.cpp bench.cpp
HEADERS = arithmetic.hpp keygen.hpp rsa.hpp sha384.hpp oaep.hpp

.PHONY: all test bench clean
all: lab2

lab2: $(SOURCES) $(HEADERS)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) $(SOURCES) $(LDFLAGS) -o $@

test: lab2
	./lab2 test

bench: lab2
	./lab2 bench

clean:
	$(RM) lab2
