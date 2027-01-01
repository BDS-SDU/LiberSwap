#include "puzzle.h"
#include "gmp.h"

LHP_Puzzle::LHP_Puzzle() {
    mpz_init(u);
    mpz_init(v);
}


LHP_Puzzle::LHP_Puzzle(const LHP_Puzzle& other) {
    mpz_init_set(u, other.u);
    mpz_init_set(v, other.v);
}


LHP_Puzzle& LHP_Puzzle::operator=(const LHP_Puzzle& other) {
    if (this != &other) { 
        mpz_set(u, other.u);
        mpz_set(v, other.v);
    }
    return *this;
}

LHP_Puzzle::~LHP_Puzzle() {
    mpz_clear(u);
    mpz_clear(v);
}
