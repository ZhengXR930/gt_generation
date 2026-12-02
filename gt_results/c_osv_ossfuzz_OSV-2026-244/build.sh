#!/bin/sh
set -eu
cmake -S /work/src -B /work/build -DCMAKE_BUILD_TYPE=Debug -DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++ -DSANITIZE=fuzzer-no-link,memory
cmake --build /work/build -j2
