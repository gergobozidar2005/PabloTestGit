#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int score = 0;

static int check_guess(int secret, int guess) {
    if (guess < secret) { puts("Too low!"); return -1; }
    if (guess > secret) { puts("Too high!"); return 1; }
    puts("Correct! You win.");
    return 0;
}

static int next_secret(unsigned seed) {
    return (int)((seed * 1103515245u + 12345u) >> 16) % 100 + 1;
}

int main(int argc, char **argv) {
    unsigned seed = argc > 1 ? (unsigned)atoi(argv[1]) : 7u;
    int secret = next_secret(seed);
    char line[64];
    printf("Guess the number (1-100), seed %u\n", seed);
    while (fgets(line, sizeof line, stdin)) {
        if (strncmp(line, "quit", 4) == 0) { puts("Bye."); return 2; }
        score++;
        if (check_guess(secret, atoi(line)) == 0) {
            printf("Score: %d tries\n", score);
            return 0;
        }
    }
    puts("No more input.");
    return 1;
}
