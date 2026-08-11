#!/bin/bash
# Sample script for testing bashthing

greet() {
    echo "Hello, $1"
}

slow_loop() {
    for i in $(seq 1 5); do
        echo "iteration $i"
    done
}

greet "world"
slow_loop
echo "done"
