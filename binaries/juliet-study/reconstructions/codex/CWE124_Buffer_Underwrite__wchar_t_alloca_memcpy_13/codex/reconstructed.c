#include <wchar.h>
#include <string.h>
#include <alloca.h>
int main(void){wchar_t src[32]=L"AAAAAAAAAAAAAAAA";wchar_t *dst=alloca(8*sizeof(wchar_t));memcpy(dst,src,32*sizeof(wchar_t));wprintf(L"%ls\\n",dst);return 0;}

