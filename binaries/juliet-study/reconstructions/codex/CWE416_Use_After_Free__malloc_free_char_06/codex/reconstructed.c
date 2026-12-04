#include <stdio.h>
#include <stdlib.h>
int main(void){char *p=malloc(16);if(!p)return -1;free(p);printf("%c\\n",p[0]);return 0;}

