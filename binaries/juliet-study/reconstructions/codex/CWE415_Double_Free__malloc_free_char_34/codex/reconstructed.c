#include <stdlib.h>
int main(void){char *p=malloc(16);if(!p)return -1;free(p);if(1)free(p);return 0;}

