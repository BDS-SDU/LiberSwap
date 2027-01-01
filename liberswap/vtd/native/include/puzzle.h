#include <gmp.h>

#ifndef __LHP_PUZZLE__
#define __LHP_PUZZLE__

class LHP_Puzzle {
public:
    mpz_t u;
    mpz_t v;

    LHP_Puzzle();
    LHP_Puzzle(const LHP_Puzzle& other);
    LHP_Puzzle& operator=(const LHP_Puzzle& other); 
    ~LHP_Puzzle();
};

#endif 
