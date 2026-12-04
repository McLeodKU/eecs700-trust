#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int main(void){char src[32]="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";char *dst=malloc(8);if(!dst)return -1;memcpy(dst,src,32);for(int i=0;i<32;i++)putchar(dst[i]);putchar('\\n');free(dst);return 0;}

