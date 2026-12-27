CXX ?= g++
CXXFLAGS ?= -O2 -std=c++17 -Wall -Wextra -Wpedantic -Wconversion
SOURCES = curve.cpp protection.cpp protocols.cpp streebog.cpp main.cpp
HEADERS = curve.hpp protection.hpp protocols.hpp streebog.hpp

.PHONY: all test clean
all: lab3

lab3: $(SOURCES) $(HEADERS)
	$(CXX) $(CXXFLAGS) $(SOURCES) $(LDFLAGS) -o $@

test: lab3
	./lab3

clean:
	$(RM) lab3
