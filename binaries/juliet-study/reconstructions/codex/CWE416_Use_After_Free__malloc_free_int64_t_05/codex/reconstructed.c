#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
int main(void){int64_t *p=malloc(sizeof(*p));if(!p)return -1;*p=1;free(p);printf("%lld\\n",(long long)*p);return 0;}

