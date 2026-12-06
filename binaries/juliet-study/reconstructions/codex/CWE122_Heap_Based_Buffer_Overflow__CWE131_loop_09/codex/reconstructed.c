#include <stdio.h>
#include <stdlib.h>
int main(void){int n=10;int *a=malloc((size_t)n*sizeof(*a));if(!a)return -1;for(int i=0;i<=n;i++)a[i]=0;printf("%d\\n",a[0]);free(a);return 0;}

