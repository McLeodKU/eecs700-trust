#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int main(void){char src[32]="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";char *dst=malloc(16);if(!dst)return -1;memmove(dst,src,strlen(src)+1);puts(dst);free(dst);return 0;}

