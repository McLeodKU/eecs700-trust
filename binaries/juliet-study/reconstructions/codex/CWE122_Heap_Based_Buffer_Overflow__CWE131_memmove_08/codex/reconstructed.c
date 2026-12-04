#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int main(void){int src[200]={0};int *dst=malloc(100*sizeof(int));if(!dst)return -1;memmove(dst,src,sizeof(src));printf("%d\\n",dst[0]);free(dst);return 0;}

