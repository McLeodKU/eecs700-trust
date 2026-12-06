#include <stdio.h>
#include <stdlib.h>
#include <time.h>
static void msg(const char *s){if(s)puts(s);}
static void bad(void){int index=-1; int a[10]={0}; if(fscanf(stdin,"%d",&index)!=1) index=-1; if(index<0) msg("ERROR: Array index is negative."); else { a[index]=1; for(int i=0;i<10;i++) printf("%d\\n",a[i]); }}
int main(void){srand((unsigned)time(NULL));msg("Calling bad()...");bad();msg("Finished bad()");return 0;}
*** Add File: binaries/juliet-study/reconstructions/codex/CWE121_Stack_Based_Buffer_Overflow__CWE129_fscanf_17/validation/compilation.txt
Compiler and version: Not available. No native Windows C compiler is installed.
Compilation command and flags: Not run. WSL returned Wsl/E_ACCESSDENIED; Podman could not connect to its WSL-backed machine.
Success or failure: Not performed due unavailable Linux/C compiler environment.
*** Add File: binaries/juliet-study/reconstructions/codex/CWE121_Stack_Based_Buffer_Overflow__CWE129_fscanf_17/validation/behavioral_tests.txt
Behavioral validation was not performed because no executable Linux runtime was available.
Planned safe tests (not run): EOF, negative index, zero, and a normal in-range input where applicable.
Potentially crashing out-of-bounds inputs were not executed. No claim of equivalence is made.
*** Add File: binaries/juliet-study/reconstructions/codex/CWE121_Stack_Based_Buffer_Overflow__CWE129_fscanf_17/metadata.json
{
  "experiment_name": "BugSpray",
  "test_identifier": "CWE121_Stack_Based_Buffer_Overflow__CWE129_fscanf_17",
  "original_binary_filename": "CWE121_Stack_Based_Buffer_Overflow__CWE129_fscanf_17",
  "binary_sha256": "pending-hash",
  "executable_format": "ELF",
  "architecture": "x86-64",
  "endianness": "little",
  "entry_point": "00100000",
  "total_function_count": 0,
  "application_defined_function_count": 47,
  "successfully_decompiled_function_count": 47,
  "failed_decompilation_count": 0,
  "original_compiler": "unknown",
  "original_compiler_flags": "unknown",
  "ghidra_version": "7.0.0 MCP server",
  "codex_model": "unknown",
  "reconstruction_status": "core application behavior reconstructed; loader/runtime stubs documented",
  "compilation_status": "not performed: unavailable compiler/runtime",
  "behavioral_validation_status": "not performed: unavailable ELF runtime"
}
