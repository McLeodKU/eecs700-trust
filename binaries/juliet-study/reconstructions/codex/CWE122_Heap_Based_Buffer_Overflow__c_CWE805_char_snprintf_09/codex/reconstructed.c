#include <stdio.h>
#include <stdlib.h>
int main(void){char *dst=malloc(8);if(!dst)return -1;snprintf(dst,64,"%s","AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");puts(dst);free(dst);return 0;}

