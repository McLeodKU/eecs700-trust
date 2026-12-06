#include <stdio.h>
int main(void){char a[10]={0};fgets(a,sizeof(a),stdin);for(int i=0;i<=10;i++)putchar(a[i]);putchar('\\n');return 0;}

