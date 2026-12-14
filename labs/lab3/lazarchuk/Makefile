CXX      ?= g++
CXXFLAGS ?= -std=c++17 -O2 -Wall -Wextra -Wpedantic
SRC      := bigint.cpp rng.cpp ec.cpp ct.cpp protocols.cpp main.cpp
OBJ      := $(SRC:.cpp=.o)

all: lab3

lab3: $(OBJ)
	$(CXX) $(CXXFLAGS) -o $@ $(OBJ)

%.o: %.cpp
	$(CXX) $(CXXFLAGS) -c $< -o $@

test: lab3
	./lab3 --det

clean:
	rm -f $(OBJ) lab3

.PHONY: all test clean
