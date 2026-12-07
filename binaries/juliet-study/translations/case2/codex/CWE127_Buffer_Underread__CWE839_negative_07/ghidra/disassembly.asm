{
  "program": "CWE127_Buffer_Underread__CWE839_negative_07",
  "instructions": [
    {
      "address": "00101000",
      "instruction": "SUB RSP,0x8"
    },
    {
      "address": "00101004",
      "instruction": "MOV RAX,qword ptr [0x00103fd0]"
    },
    {
      "address": "0010100b",
      "instruction": "TEST RAX,RAX"
    },
    {
      "address": "0010100e",
      "instruction": "JZ 0x00101012"
    },
    {
      "address": "00101010",
      "instruction": "CALL RAX"
    },
    {
      "address": "00101012",
      "instruction": "ADD RSP,0x8"
    },
    {
      "address": "00101016",
      "instruction": "RET"
    }
  ],
  "count": 7
}
{
  "program": "CWE127_Buffer_Underread__CWE839_negative_07",
  "instructions": [
    {
      "address": "00101020",
      "instruction": "PUSH qword ptr [0x00103ff0]"
    },
    {
      "address": "00101026",
      "instruction": "JMP qword ptr [0x00103ff8]"
    }
  ],
  "count": 2
}
{
  "program": "CWE127_Buffer_Underread__CWE839_negative_07",
  "instructions": [
    {
      "address": "001010e0",
      "instruction": "XOR EBP,EBP"
    },
    {
      "address": "001010e2",
      "instruction": "MOV R9,RDX"
    },
    {
      "address": "001010e5",
      "instruction": "POP RSI"
    },
    {
      "address": "001010e6",
      "instruction": "MOV RDX,RSP"
    },
    {
      "address": "001010e9",
      "instruction": "AND RSP,-0x10"
    },
    {
      "address": "001010ed",
      "instruction": "PUSH RAX"
    },
    {
      "address": "001010ee",
      "instruction": "PUSH RSP"
    },
    {
      "address": "001010ef",
      "instruction": "XOR R8D,R8D"
    },
    {
      "address": "001010f2",
      "instruction": "XOR ECX,ECX"
    },
    {
      "address": "001010f4",
      "instruction": "LEA RDI,[0x101230]"
    },
    {
      "address": "001010fb",
      "instruction": "CALL qword ptr [0x00103fc0]"
    },
    {
      "address": "00101101",
      "instruction": "HLT"
    }
  ],
  "count": 12
}
{
  "program": "CWE127_Buffer_Underread__CWE839_negative_07",
  "instructions": [
    {
      "address": "00101110",
      "instruction": "LEA RDI,[0x104070]"
    },
    {
      "address": "00101117",
      "instruction": "LEA RAX,[0x104070]"
    },
    {
      "address": "0010111e",
      "instruction": "CMP RAX,RDI"
    },
    {
      "address": "00101121",
      "instruction": "JZ 0x00101138"
    },
    {
      "address": "00101123",
      "instruction": "MOV RAX,qword ptr [0x00103fc8]"
    },
    {
      "address": "0010112a",
      "instruction": "TEST RAX,RAX"
    },
    {
      "address": "0010112d",
      "instruction": "JZ 0x00101138"
    },
    {
      "address": "0010112f",
      "instruction": "JMP RAX"
    },
    {
      "address": "00101138",
      "instruction": "RET"
    }
  ],
  "count": 9
}
{
  "program": "CWE127_Buffer_Underread__CWE839_negative_07",
  "instructions": [
    {
      "address": "00101140",
      "instruction": "LEA RDI,[0x104070]"
    },
    {
      "address": "00101147",
      "instruction": "LEA RSI,[0x104070]"
    },
    {
      "address": "0010114e",
      "instruction": "SUB RSI,RDI"
    },
    {
      "address": "00101151",
      "instruction": "MOV RAX,RSI"
    },
    {
      "address": "00101154",
      "instruction": "SHR RSI,0x3f"
    },
    {
      "address": "00101158",
      "instruction": "SAR RAX,0x3"
    },
    {
      "address": "0010115c",
      "instruction": "ADD RSI,RAX"
    },
    {
      "address": "0010115f",
      "instruction": "SAR RSI,0x1"
    },
    {
      "address": "00101162",
      "instruction": "JZ 0x00101178"
    },
    {
      "address": "00101164",
      "instruction": "MOV RAX,qword ptr [0x00103fd8]"
    },
    {
      "address": "0010116b",
      "instruction": "TEST RAX,RAX"
    },
    {
      "address": "0010116e",
      "instruction": "JZ 0x00101178"
    },
    {
      "address": "00101170",
      "instruction": "JMP RAX"
    },
    {
      "address": "00101178",
      "instruction": "RET"
    }
  ],
  "count": 14
}
{
  "program": "CWE127_Buffer_Underread__CWE839_negative_07",
  "instructions": [
    {
      "address": "00101180",
      "instruction": "ENDBR64"
    },
    {
      "address": "00101184",
      "instruction": "CMP byte ptr [0x00104070],0x0"
    },
    {
      "address": "0010118b",
      "instruction": "JNZ 0x001011b8"
    },
    {
      "address": "0010118d",
      "instruction": "PUSH RBP"
    },
    {
      "address": "0010118e",
      "instruction": "CMP qword ptr [0x00103fe0],0x0"
    },
    {
      "address": "00101196",
      "instruction": "MOV RBP,RSP"
    },
    {
      "address": "00101199",
      "instruction": "JZ 0x001011a7"
    },
    {
      "address": "0010119b",
      "instruction": "MOV RDI,qword ptr [0x00104058]"
    },
    {
      "address": "001011a2",
      "instruction": "CALL 0x001010d0"
    },
    {
      "address": "001011a7",
      "instruction": "CALL 0x00101110"
    },
    {
      "address": "001011ac",
      "instruction": "MOV byte ptr [0x00104070],0x1"
    },
    {
      "address": "001011b3",
      "instruction": "POP RBP"
    },
    {
      "address": "001011b4",
      "instruction": "RET"
    },
    {
      "address": "001011b8",
      "instruction": "RET"
    }
  ],
  "count": 14
}
{
  "program": "CWE127_Buffer_Underread__CWE839_negative_07",
  "instructions": [
    {
      "address": "001011c9",
      "instruction": "PUSH RBP"
    },
    {
      "address": "001011ca",
      "instruction": "MOV RBP,RSP"
    },
    {
      "address": "001011cd",
      "instruction": "SUB RSP,0x30"
    },
    {
      "address": "001011d1",
      "instruction": "MOV dword ptr [RBP + -0x4],0xffffffff"
    },
    {
      "address": "001011d8",
      "instruction": "MOV EAX,dword ptr [0x00104060]"
    },
    {
      "address": "001011de",
      "instruction": "CMP EAX,0x5"
    },
    {
      "address": "001011e1",
      "instruction": "JNZ 0x001011ea"
    },
    {
      "address": "001011e3",
      "instruction": "MOV dword ptr [RBP + -0x4],0xfffffffb"
    },
    {
      "address": "001011ea",
      "instruction": "MOV EAX,dword ptr [0x00104060]"
    },
    {
      "address": "001011f0",
      "instruction": "CMP EAX,0x5"
    },
    {
      "address": "001011f3",
      "instruction": "JNZ 0x0010122d"
    },
    {
      "address": "001011f5",
      "instruction": "PXOR XMM0,XMM0"
    },
    {
      "address": "001011f9",
      "instruction": "MOVAPS xmmword ptr [RBP + -0x30],XMM0"
    },
    {
      "address": "001011fd",
      "instruction": "MOVAPS xmmword ptr [RBP + -0x20],XMM0"
    },
    {
      "address": "00101201",
      "instruction": "MOVQ qword ptr [RBP + -0x10],XMM0"
    },
    {
      "address": "00101206",
      "instruction": "CMP dword ptr [RBP + -0x4],0x9"
    },
    {
      "address": "0010120a",
      "instruction": "JG 0x0010121e"
    },
    {
      "address": "0010120c",
      "instruction": "MOV EAX,dword ptr [RBP + -0x4]"
    },
    {
      "address": "0010120f",
      "instruction": "CDQE"
    },
    {
      "address": "00101211",
      "instruction": "MOV EAX,dword ptr [RBP + RAX*0x4 + -0x30]"
    },
    {
      "address": "00101215",
      "instruction": "MOV EDI,EAX"
    },
    {
      "address": "00101217",
      "instruction": "CALL 0x001012d2"
    },
    {
      "address": "0010121c",
      "instruction": "JMP 0x0010122d"
    },
    {
      "address": "0010121e",
      "instruction": "LEA RAX,[0x102008]"
    },
    {
      "address": "00101225",
      "instruction": "MOV RDI,RAX"
    },
    {
      "address": "00101228",
      "instruction": "CALL 0x0010127f"
    },
    {
      "address": "0010122d",
      "instruction": "NOP"
    },
    {
      "address": "0010122e",
      "instruction": "LEAVE"
    },
    {
      "address": "0010122f",
      "instruction": "RET"
    }
  ],
  "count": 29
}
{
  "program": "CWE127_Buffer_Underread__CWE839_negative_07",
  "instructions": [
    {
      "address": "00101230",
      "instruction": "PUSH RBP"
    },
    {
      "address": "00101231",
      "instruction": "MOV RBP,RSP"
    },
    {
      "address": "00101234",
      "instruction": "SUB RSP,0x10"
    },
    {
      "address": "00101238",
      "instruction": "MOV dword ptr [RBP + -0x4],EDI"
    },
    {
      "address": "0010123b",
      "instruction": "MOV qword ptr [RBP + -0x10],RSI"
    },
    {
      "address": "0010123f",
      "instruction": "MOV EDI,0x0"
    },
    {
      "address": "00101244",
      "instruction": "CALL 0x00101080"
    },
    {
      "address": "00101249",
      "instruction": "MOV EDI,EAX"
    },
    {
      "address": "0010124b",
      "instruction": "CALL 0x00101060"
    },
    {
      "address": "00101250",
      "instruction": "LEA RAX,[0x102027]"
    },
    {
      "address": "00101257",
      "instruction": "MOV RDI,RAX"
    },
    {
      "address": "0010125a",
      "instruction": "CALL 0x0010127f"
    },
    {
      "address": "0010125f",
      "instruction": "MOV EAX,0x0"
    },
    {
      "address": "00101264",
      "instruction": "CALL 0x001011c9"
    },
    {
      "address": "00101269",
      "instruction": "LEA RAX,[0x102038]"
    },
    {
      "address": "00101270",
      "instruction": "MOV RDI,RAX"
    },
    {
      "address": "00101273",
      "instruction": "CALL 0x0010127f"
    },
    {
      "address": "00101278",
      "instruction": "MOV EAX,0x0"
    },
    {
      "address": "0010127d",
      "instruction": "LEAVE"
    },
    {
      "address": "0010127e",
      "instruction": "RET"
    }
  ],
  "count": 20
}
{
  "program": "CWE127_Buffer_Underread__CWE839_negative_07",
  "instructions": [
    {
      "address": "0010127f",
      "instruction": "PUSH RBP"
    },
    {
      "address": "00101280",
      "instruction": "MOV RBP,RSP"
    },
    {
      "address": "00101283",
      "instruction": "SUB RSP,0x10"
    },
    {
      "address": "00101287",
      "instruction": "MOV qword ptr [RBP + -0x8],RDI"
    },
    {
      "address": "0010128b",
      "instruction": "CMP qword ptr [RBP + -0x8],0x0"
    },
    {
      "address": "00101290",
      "instruction": "JZ 0x0010129e"
    },
    {
      "address": "00101292",
      "instruction": "MOV RAX,qword ptr [RBP + -0x8]"
    },
    {
      "address": "00101296",
      "instruction": "MOV RDI,RAX"
    },
    {
      "address": "00101299",
      "instruction": "CALL 0x00101030"
    },
    {
      "address": "0010129e",
      "instruction": "NOP"
    },
    {
      "address": "0010129f",
      "instruction": "LEAVE"
    },
    {
      "address": "001012a0",
      "instruction": "RET"
    }
  ],
  "count": 12
}
{
  "program": "CWE127_Buffer_Underread__CWE839_negative_07",
  "instructions": [
    {
      "address": "001012a1",
      "instruction": "PUSH RBP"
    },
    {
      "address": "001012a2",
      "instruction": "MOV RBP,RSP"
    },
    {
      "address": "001012a5",
      "instruction": "SUB RSP,0x10"
    },
    {
      "address": "001012a9",
      "instruction": "MOV qword ptr [RBP + -0x8],RDI"
    },
    {
      "address": "001012ad",
      "instruction": "CMP qword ptr [RBP + -0x8],0x0"
    },
    {
      "address": "001012b2",
      "instruction": "JZ 0x001012cf"
    },
    {
      "address": "001012b4",
      "instruction": "MOV RAX,qword ptr [RBP + -0x8]"
    },
    {
      "address": "001012b8",
      "instruction": "MOV RSI,RAX"
    },
    {
      "address": "001012bb",
      "instruction": "LEA RAX,[0x102048]"
    },
    {
      "address": "001012c2",
      "instruction": "MOV RDI,RAX"
    },
    {
      "address": "001012c5",
      "instruction": "MOV EAX,0x0"
    },
    {
      "address": "001012ca",
      "instruction": "CALL 0x00101090"
    },
    {
      "address": "001012cf",
      "instruction": "NOP"
    },
    {
      "address": "001012d0",
      "instruction": "LEAVE"
    },
    {
      "address": "001012d1",
      "instruction": "RET"
    }
  ],
  "count": 15
}
{
  "program": "CWE127_Buffer_Underread__CWE839_negative_07",
  "instructions": [
    {
      "address": "001012d2",
      "instruction": "PUSH RBP"
    },
    {
      "address": "001012d3",
      "instruction": "MOV RBP,RSP"
    },
    {
      "address": "001012d6",
      "instruction": "SUB RSP,0x10"
    },
    {
      "address": "001012da",
      "instruction": "MOV dword ptr [RBP + -0x4],EDI"
    },
    {
      "address": "001012dd",
      "instruction": "MOV EAX,dword ptr [RBP + -0x4]"
    },
    {
      "address": "001012e0",
      "instruction": "MOV ESI,EAX"
    },
    {
      "address": "001012e2",
      "instruction": "LEA RAX,[0x10205c]"
    },
    {
      "address": "001012e9",
      "instruction": "MOV RDI,RAX"
    },
    {
      "address": "001012ec",
      "instruction": "MOV EAX,0x0"
    },
    {
      "address": "001012f1",
      "instruction": "CALL 0x00101050"
    },
    {
      "address": "001012f6",
      "instruction": "NOP"
    },
    {
      "address": "001012f7",
      "instruction": "LEAVE"
    },
    {
      "address": "001012f8",
      "instruction": "RET"
    }
  ],
  "count": 13
}
{
  "program": "CWE127_Buffer_Underread__CWE839_negative_07",
  "instructions": [
    {
      "address": "001012f9",
      "instruction": "PUSH RBP"
    },
    {
      "address": "001012fa",
      "instruction": "MOV RBP,RSP"
    },
    {
      "address": "001012fd",
      "instruction": "SUB RSP,0x10"
    },
    {
      "address": "00101301",
      "instruction": "MOV EAX,EDI"
    },
    {
      "address": "00101303",
      "instruction": "MOV word ptr [RBP + -0x4],AX"
    },
    {
      "address": "00101307",
      "instruction": "MOVSX EAX,word ptr [RBP + -0x4]"
    },
    {
      "address": "0010130b",
      "instruction": "MOV ESI,EAX"
    },
    {
      "address": "0010130d",
      "instruction": "LEA RAX,[0x102060]"
    },
    {
      "address": "00101314",
      "instruction": "MOV RDI,RAX"
    },
    {
      "address": "00101317",
      "instruction": "MOV EAX,0x0"
    },
    {
      "address": "0010131c",
      "instruction": "CALL 0x00101050"
    },
    {
      "address": "00101321",
      "instruction": "NOP"
    },
    {
      "address": "00101322",
      "instruction": "LEAVE"
    },
    {
      "address": "00101323",
      "instruction": "RET"
    }
  ],
  "count": 14
}
{
  "program": "CWE127_Buffer_Underread__CWE839_negative_07",
  "instructions": [
    {
      "address": "00101324",
      "instruction": "PUSH RBP"
    },
    {
      "address": "00101325",
      "instruction": "MOV RBP,RSP"
    },
    {
      "address": "00101328",
      "instruction": "SUB RSP,0x10"
    },
    {
      "address": "0010132c",
      "instruction": "MOVSS dword ptr [RBP + -0x4],XMM0"
    },
    {
      "address": "00101331",
      "instruction": "PXOR XMM1,XMM1"
    },
    {
      "address": "00101335",
      "instruction": "CVTSS2SD XMM1,dword ptr [RBP + -0x4]"
    },
    {
      "address": "0010133a",
      "instruction": "MOVQ RAX,XMM1"
    },
    {
      "address": "0010133f",
      "instruction": "MOVQ XMM0,RAX"
    },
    {
      "address": "00101344",
      "instruction": "LEA RAX,[0x102065]"
    },
    {
      "address": "0010134b",
      "instruction": "MOV RDI,RAX"
    },
    {
      "address": "0010134e",
      "instruction": "MOV EAX,0x1"
    },
    {
      "address": "00101353",
      "instruction": "CALL 0x00101050"
    },
    {
      "address": "00101358",
      "instruction": "NOP"
    },
    {
      "address": "00101359",
      "instruction": "LEAVE"
    },
    {
      "address": "0010135a",
      "instruction": "RET"
    }
  ],
  "count": 15
}
{
  "program": "CWE127_Buffer_Underread__CWE839_negative_07",
  "instructions": [
    {
      "address": "0010135b",
      "instruction": "PUSH RBP"
    },
    {
      "address": "0010135c",
      "instruction": "MOV RBP,RSP"
    },
    {
      "address": "0010135f",
      "instruction": "SUB RSP,0x10"
    },
    {
      "address": "00101363",
      "instruction": "MOV qword ptr [RBP + -0x8],RDI"
    },
    {
      "address": "00101367",
      "instruction": "MOV RAX,qword ptr [RBP + -0x8]"
    },
    {
      "address": "0010136b",
      "instruction": "MOV RSI,RAX"
    },
    {
      "address": "0010136e",
      "instruction": "LEA RAX,[0x102069]"
    },
    {
      "address": "00101375",
      "instruction": "MOV RDI,RAX"
    },
    {
      "address": "00101378",
      "instruction": "MOV EAX,0x0"
    },
    {
      "address": "0010137d",
      "instruction": "CALL 0x00101050"
    },
    {
      "address": "00101382",
      "instruction": "NOP"
    },
    {
      "address": "00101383",
      "instruction": "LEAVE"
    },
    {
      "address": "00101384",
      "instruction": "RET"
    }
  ],
  "count": 13
}
{
  "program": "CWE127_Buffer_Underread__CWE839_negative_07",
  "instructions": [
    {
      "address": "00101385",
      "instruction": "PUSH RBP"
    },
    {
      "address": "00101386",
      "instruction": "MOV RBP,RSP"
    },
    {
      "address": "00101389",
      "instruction": "SUB RSP,0x10"
    },
    {
      "address": "0010138d",
      "instruction": "MOV qword ptr [RBP + -0x8],RDI"
    },
    {
      "address": "00101391",
      "instruction": "MOV RAX,qword ptr [RBP + -0x8]"
    },
    {
      "address": "00101395",
      "instruction": "MOV RSI,RAX"
    },
    {
      "address": "00101398",
      "instruction": "LEA RAX,[0x102069]"
    },
    {
      "address": "0010139f",
      "instruction": "MOV RDI,RAX"
    },
    {
      "address": "001013a2",
      "instruction": "MOV EAX,0x0"
    },
    {
      "address": "001013a7",
      "instruction": "CALL 0x00101050"
    },
    {
      "address": "001013ac",
      "instruction": "NOP"
    },
    {
      "address": "001013ad",
      "instruction": "LEAVE"
    },
    {
      "address": "001013ae",
      "instruction": "RET"
    }
  ],
  "count": 13
}
{
  "program": "CWE127_Buffer_Underread__CWE839_negative_07",
  "instructions": [
    {
      "address": "001013af",
      "instruction": "PUSH RBP"
    },
    {
      "address": "001013b0",
      "instruction": "MOV RBP,RSP"
    },
    {
      "address": "001013b3",
      "instruction": "SUB RSP,0x10"
    },
    {
      "address": "001013b7",
      "instruction": "MOV qword ptr [RBP + -0x8],RDI"
    },
    {
      "address": "001013bb",
      "instruction": "MOV RAX,qword ptr [RBP + -0x8]"
    },
    {
      "address": "001013bf",
      "instruction": "MOV RSI,RAX"
    },
    {
      "address": "001013c2",
      "instruction": "LEA RAX,[0x10206e]"
    },
    {
      "address": "001013c9",
      "instruction": "MOV RDI,RAX"
    },
    {
      "address": "001013cc",
      "instruction": "MOV EAX,0x0"
    },
    {
      "address": "001013d1",
      "instruction": "CALL 0x00101050"
    },
    {
      "address": "001013d6",
      "instruction": "NOP"
    },
    {
      "address": "001013d7",
      "instruction": "LEAVE"
    },
    {
      "address": "001013d8",
      "instruction": "RET"
    }
  ],
  "count": 13
}
{
  "program": "CWE127_Buffer_Underread__CWE839_negative_07",
  "instructions": [
    {
      "address": "001013d9",
      "instruction": "PUSH RBP"
    },
    {
      "address": "001013da",
      "instruction": "MOV RBP,RSP"
    },
    {
      "address": "001013dd",
      "instruction": "SUB RSP,0x10"
    },
    {
      "address": "001013e1",
      "instruction": "MOV EAX,EDI"
    },
    {
      "address": "001013e3",
      "instruction": "MOV byte ptr [RBP + -0x4],AL"
    },
    {
      "address": "001013e6",
      "instruction": "MOVSX EAX,byte ptr [RBP + -0x4]"
    },
    {
      "address": "001013ea",
      "instruction": "MOV ESI,EAX"
    },
    {
      "address": "001013ec",
      "instruction": "LEA RAX,[0x102073]"
    },
    {
      "address": "001013f3",
      "instruction": "MOV RDI,RAX"
    },
    {
      "address": "001013f6",
      "instruction": "MOV EAX,0x0"
    },
    {
      "address": "001013fb",
      "instruction": "CALL 0x00101050"
    },
    {
      "address": "00101400",
      "instruction": "NOP"
    },
    {
      "address": "00101401",
      "instruction": "LEAVE"
    },
    {
      "address": "00101402",
      "instruction": "RET"
    }
  ],
  "count": 14
}
{
  "program": "CWE127_Buffer_Underread__CWE839_negative_07",
  "instructions": [
    {
      "address": "00101403",
      "instruction": "PUSH RBP"
    },
    {
      "address": "00101404",
      "instruction": "MOV RBP,RSP"
    },
    {
      "address": "00101407",
      "instruction": "SUB RSP,0x20"
    },
    {
      "address": "0010140b",
      "instruction": "MOV dword ptr [RBP + -0x14],EDI"
    },
    {
      "address": "0010140e",
      "instruction": "MOV EAX,dword ptr [RBP + -0x14]"
    },
    {
      "address": "00101411",
      "instruction": "MOV dword ptr [RBP + -0x8],EAX"
    },
    {
      "address": "00101414",
      "instruction": "MOV dword ptr [RBP + -0x4],0x0"
    },
    {
      "address": "0010141b",
      "instruction": "LEA RAX,[RBP + -0x8]"
    },
    {
      "address": "0010141f",
      "instruction": "MOV RSI,RAX"
    },
    {
      "address": "00101422",
      "instruction": "LEA RAX,[0x102079]"
    },
    {
      "address": "00101429",
      "instruction": "MOV RDI,RAX"
    },
    {
      "address": "0010142c",
      "instruction": "MOV EAX,0x0"
    },
    {
      "address": "00101431",
      "instruction": "CALL 0x00101050"
    },
    {
      "address": "00101436",
      "instruction": "NOP"
    },
    {
      "address": "00101437",
      "instruction": "LEAVE"
    },
    {
      "address": "00101438",
      "instruction": "RET"
    }
  ],
  "count": 16
}
{
  "program": "CWE127_Buffer_Underread__CWE839_negative_07",
  "instructions": [
    {
      "address": "00101439",
      "instruction": "PUSH RBP"
    },
    {
      "address": "0010143a",
      "instruction": "MOV RBP,RSP"
    },
    {
      "address": "0010143d",
      "instruction": "SUB RSP,0x10"
    },
    {
      "address": "00101441",
      "instruction": "MOV dword ptr [RBP + -0x4],EDI"
    },
    {
      "address": "00101444",
      "instruction": "MOV EAX,dword ptr [RBP + -0x4]"
    },
    {
      "address": "00101447",
      "instruction": "MOV ESI,EAX"
    },
    {
      "address": "00101449",
      "instruction": "LEA RAX,[0x10207e]"
    },
    {
      "address": "00101450",
      "instruction": "MOV RDI,RAX"
    },
    {
      "address": "00101453",
      "instruction": "MOV EAX,0x0"
    },
    {
      "address": "00101458",
      "instruction": "CALL 0x00101050"
    },
    {
      "address": "0010145d",
      "instruction": "NOP"
    },
    {
      "address": "0010145e",
      "instruction": "LEAVE"
    },
    {
      "address": "0010145f",
      "instruction": "RET"
    }
  ],
  "count": 13
}
{
  "program": "CWE127_Buffer_Underread__CWE839_negative_07",
  "instructions": [
    {
      "address": "00101460",
      "instruction": "PUSH RBP"
    },
    {
      "address": "00101461",
      "instruction": "MOV RBP,RSP"
    },
    {
      "address": "00101464",
      "instruction": "SUB RSP,0x10"
    },
    {
      "address": "00101468",
      "instruction": "MOV EAX,EDI"
    },
    {
      "address": "0010146a",
      "instruction": "MOV byte ptr [RBP + -0x4],AL"
    },
    {
      "address": "0010146d",
      "instruction": "MOVZX EAX,byte ptr [RBP + -0x4]"
    },
    {
      "address": "00101471",
      "instruction": "MOV ESI,EAX"
    },
    {
      "address": "00101473",
      "instruction": "LEA RAX,[0x102073]"
    },
    {
      "address": "0010147a",
      "instruction": "MOV RDI,RAX"
    },
    {
      "address": "0010147d",
      "instruction": "MOV EAX,0x0"
    },
    {
      "address": "00101482",
      "instruction": "CALL 0x00101050"
    },
    {
      "address": "00101487",
      "instruction": "NOP"
    },
    {
      "address": "00101488",
      "instruction": "LEAVE"
    },
    {
      "address": "00101489",
      "instruction": "RET"
    }
  ],
  "count": 14
}
{
  "program": "CWE127_Buffer_Underread__CWE839_negative_07",
  "instructions": [
    {
      "address": "0010148a",
      "instruction": "PUSH RBP"
    },
    {
      "address": "0010148b",
      "instruction": "MOV RBP,RSP"
    },
    {
      "address": "0010148e",
      "instruction": "SUB RSP,0x10"
    },
    {
      "address": "00101492",
      "instruction": "MOVSD qword ptr [RBP + -0x8],XMM0"
    },
    {
      "address": "00101497",
      "instruction": "MOV RAX,qword ptr [RBP + -0x8]"
    },
    {
      "address": "0010149b",
      "instruction": "MOVQ XMM0,RAX"
    },
    {
      "address": "001014a0",
      "instruction": "LEA RAX,[0x102082]"
    },
    {
      "address": "001014a7",
      "instruction": "MOV RDI,RAX"
    },
    {
      "address": "001014aa",
      "instruction": "MOV EAX,0x1"
    },
    {
      "address": "001014af",
      "instruction": "CALL 0x00101050"
    },
    {
      "address": "001014b4",
      "instruction": "NOP"
    },
    {
      "address": "001014b5",
      "instruction": "LEAVE"
    },
    {
      "address": "001014b6",
      "instruction": "RET"
    }
  ],
  "count": 13
}
{
  "program": "CWE127_Buffer_Underread__CWE839_negative_07",
  "instructions": [
    {
      "address": "001014b7",
      "instruction": "PUSH RBP"
    },
    {
      "address": "001014b8",
      "instruction": "MOV RBP,RSP"
    },
    {
      "address": "001014bb",
      "instruction": "SUB RSP,0x10"
    },
    {
      "address": "001014bf",
      "instruction": "MOV qword ptr [RBP + -0x8],RDI"
    },
    {
      "address": "001014c3",
      "instruction": "MOV RAX,qword ptr [RBP + -0x8]"
    },
    {
      "address": "001014c7",
      "instruction": "MOV EDX,dword ptr [RAX + 0x4]"
    },
    {
      "address": "001014ca",
      "instruction": "MOV RAX,qword ptr [RBP + -0x8]"
    },
    {
      "address": "001014ce",
      "instruction": "MOV EAX,dword ptr [RAX]"
    },
    {
      "address": "001014d0",
      "instruction": "MOV ESI,EAX"
    },
    {
      "address": "001014d2",
      "instruction": "LEA RAX,[0x102086]"
    },
    {
      "address": "001014d9",
      "instruction": "MOV RDI,RAX"
    },
    {
      "address": "001014dc",
      "instruction": "MOV EAX,0x0"
    },
    {
      "address": "001014e1",
      "instruction": "CALL 0x00101050"
    },
    {
      "address": "001014e6",
      "instruction": "NOP"
    },
    {
      "address": "001014e7",
      "instruction": "LEAVE"
    },
    {
      "address": "001014e8",
      "instruction": "RET"
    }
  ],
  "count": 16
}
{
  "program": "CWE127_Buffer_Underread__CWE839_negative_07",
  "instructions": [
    {
      "address": "001014e9",
      "instruction": "PUSH RBP"
    },
    {
      "address": "001014ea",
      "instruction": "MOV RBP,RSP"
    },
    {
      "address": "001014ed",
      "instruction": "SUB RSP,0x20"
    },
    {
      "address": "001014f1",
      "instruction": "MOV qword ptr [RBP + -0x18],RDI"
    },
    {
      "address": "001014f5",
      "instruction": "MOV qword ptr [RBP + -0x20],RSI"
    },
    {
      "address": "001014f9",
      "instruction": "MOV qword ptr [RBP + -0x8],0x0"
    },
    {
      "address": "00101501",
      "instruction": "JMP 0x0010152f"
    },
    {
      "address": "00101503",
      "instruction": "MOV RDX,qword ptr [RBP + -0x18]"
    },
    {
      "address": "00101507",
      "instruction": "MOV RAX,qword ptr [RBP + -0x8]"
    },
    {
      "address": "0010150b",
      "instruction": "ADD RAX,RDX"
    },
    {
      "address": "0010150e",
      "instruction": "MOVZX EAX,byte ptr [RAX]"
    },
    {
      "address": "00101511",
      "instruction": "MOVZX EAX,AL"
    },
    {
      "address": "00101514",
      "instruction": "MOV ESI,EAX"
    },
    {
      "address": "00101516",
      "instruction": "LEA RAX,[0x102090]"
    },
    {
      "address": "0010151d",
      "instruction": "MOV RDI,RAX"
    },
    {
      "address": "00101520",
      "instruction": "MOV EAX,0x0"
    },
    {
      "address": "00101525",
      "instruction": "CALL 0x00101050"
    },
    {
      "address": "0010152a",
      "instruction": "ADD qword ptr [RBP + -0x8],0x1"
    },
    {
      "address": "0010152f",
      "instruction": "MOV RAX,qword ptr [RBP + -0x8]"
    },
    {
      "address": "00101533",
      "instruction": "CMP RAX,qword ptr [RBP + -0x20]"
    },
    {
      "address": "00101537",
      "instruction": "JC 0x00101503"
    },
    {
      "address": "00101539",
      "instruction": "LEA RAX,[0x102095]"
    },
    {
      "address": "00101540",
      "instruction": "MOV RDI,RAX"
    },
    {
      "address": "00101543",
      "instruction": "CALL 0x00101030"
    },
    {
      "address": "00101548",
      "instruction": "NOP"
    },
    {
      "address": "00101549",
      "instruction": "LEAVE"
    },
    {
      "address": "0010154a",
      "instruction": "RET"
    }
  ],
  "count": 27
}
{
  "program": "CWE127_Buffer_Underread__CWE839_negative_07",
  "instructions": [
    {
      "address": "0010154b",
      "instruction": "PUSH RBP"
    },
    {
      "address": "0010154c",
      "instruction": "MOV RBP,RSP"
    },
    {
      "address": "0010154f",
      "instruction": "SUB RSP,0x30"
    },
    {
      "address": "00101553",
      "instruction": "MOV qword ptr [RBP + -0x18],RDI"
    },
    {
      "address": "00101557",
      "instruction": "MOV qword ptr [RBP + -0x20],RSI"
    },
    {
      "address": "0010155b",
      "instruction": "MOV qword ptr [RBP + -0x28],RDX"
    },
    {
      "address": "0010155f",
      "instruction": "MOV qword ptr [RBP + -0x8],0x0"
    },
    {
      "address": "00101567",
      "instruction": "JMP 0x001015ae"
    },
    {
      "address": "00101569",
      "instruction": "MOV RAX,qword ptr [RBP + -0x8]"
    },
    {
      "address": "0010156d",
      "instruction": "LEA RDX,[RAX + RAX*0x1]"
    },
    {
      "address": "00101571",
      "instruction": "MOV RAX,qword ptr [RBP + -0x28]"
    },
    {
      "address": "00101575",
      "instruction": "LEA RCX,[RDX + RAX*0x1]"
    },
    {
      "address": "00101579",
      "instruction": "LEA RAX,[RBP + -0xc]"
    },
    {
      "address": "0010157d",
      "instruction": "MOV RDX,RAX"
    },
    {
      "address": "00101580",
      "instruction": "LEA RAX,[0x102090]"
    },
    {
      "address": "00101587",
      "instruction": "MOV RSI,RAX"
    },
    {
      "address": "0010158a",
      "instruction": "MOV RDI,RCX"
    },
    {
      "address": "0010158d",
      "instruction": "MOV EAX,0x0"
    },
    {
      "address": "00101592",
      "instruction": "CALL 0x001010a0"
    },
    {
      "address": "00101597",
      "instruction": "MOV ECX,dword ptr [RBP + -0xc]"
    },
    {
      "address": "0010159a",
      "instruction": "MOV RDX,qword ptr [RBP + -0x18]"
    },
    {
      "address": "0010159e",
      "instruction": "MOV RAX,qword ptr [RBP + -0x8]"
    },
    {
      "address": "001015a2",
      "instruction": "ADD RAX,RDX"
    },
    {
      "address": "001015a5",
      "instruction": "MOV EDX,ECX"
    },
    {
      "address": "001015a7",
      "instruction": "MOV byte ptr [RAX],DL"
    },
    {
      "address": "001015a9",
      "instruction": "ADD qword ptr [RBP + -0x8],0x1"
    },
    {
      "address": "001015ae",
      "instruction": "MOV RAX,qword ptr [RBP + -0x8]"
    },
    {
      "address": "001015b2",
      "instruction": "CMP RAX,qword ptr [RBP + -0x20]"
    },
    {
      "address": "001015b6",
      "instruction": "JNC 0x00101625"
    },
    {
      "address": "001015b8",
      "instruction": "CALL 0x001010c0"
    },
    {
      "address": "001015bd",
      "instruction": "MOV RAX,qword ptr [RAX]"
    },
    {
      "address": "001015c0",
      "instruction": "MOV RDX,qword ptr [RBP + -0x8]"
    },
    {
      "address": "001015c4",
      "instruction": "LEA RCX,[RDX + RDX*0x1]"
    },
    {
      "address": "001015c8",
      "instruction": "MOV RDX,qword ptr [RBP + -0x28]"
    },
    {
      "address": "001015cc",
      "instruction": "ADD RDX,RCX"
    },
    {
      "address": "001015cf",
      "instruction": "MOVZX EDX,byte ptr [RDX]"
    },
    {
      "address": "001015d2",
      "instruction": "MOVSX RDX,DL"
    },
    {
      "address": "001015d6",
      "instruction": "ADD RDX,RDX"
    },
    {
      "address": "001015d9",
      "instruction": "ADD RAX,RDX"
    },
    {
      "address": "001015dc",
      "instruction": "MOVZX EAX,word ptr [RAX]"
    },
    {
      "address": "001015df",
      "instruction": "MOVZX EAX,AX"
    },
    {
      "address": "001015e2",
      "instruction": "AND EAX,0x1000"
    },
    {
      "address": "001015e7",
      "instruction": "TEST EAX,EAX"
    },
    {
      "address": "001015e9",
      "instruction": "JZ 0x00101625"
    },
    {
      "address": "001015eb",
      "instruction": "CALL 0x001010c0"
    },
    {
      "address": "001015f0",
      "instruction": "MOV RAX,qword ptr [RAX]"
    },
    {
      "address": "001015f3",
      "instruction": "MOV RDX,qword ptr [RBP + -0x8]"
    },
    {
      "address": "001015f7",
      "instruction": "ADD RDX,RDX"
    },
    {
      "address": "001015fa",
      "instruction": "LEA RCX,[RDX + 0x1]"
    },
    {
      "address": "001015fe",
      "instruction": "MOV RDX,qword ptr [RBP + -0x28]"
    },
    {
      "address": "00101602",
      "instruction": "ADD RDX,RCX"
    },
    {
      "address": "00101605",
      "instruction": "MOVZX EDX,byte ptr [RDX]"
    },
    {
      "address": "00101608",
      "instruction": "MOVSX RDX,DL"
    },
    {
      "address": "0010160c",
      "instruction": "ADD RDX,RDX"
    },
    {
      "address": "0010160f",
      "instruction": "ADD RAX,RDX"
    },
    {
      "address": "00101612",
      "instruction": "MOVZX EAX,word ptr [RAX]"
    },
    {
      "address": "00101615",
      "instruction": "MOVZX EAX,AX"
    },
    {
      "address": "00101618",
      "instruction": "AND EAX,0x1000"
    },
    {
      "address": "0010161d",
      "instruction": "TEST EAX,EAX"
    },
    {
      "address": "0010161f",
      "instruction": "JNZ 0x00101569"
    },
    {
      "address": "00101625",
      "instruction": "MOV RAX,qword ptr [RBP + -0x8]"
    },
    {
      "address": "00101629",
      "instruction": "LEAVE"
    },
    {
      "address": "0010162a",
      "instruction": "RET"
    }
  ],
  "count": 63
}
{
  "program": "CWE127_Buffer_Underread__CWE839_negative_07",
  "instructions": [
    {
      "address": "0010162b",
      "instruction": "PUSH RBP"
    },
    {
      "address": "0010162c",
      "instruction": "MOV RBP,RSP"
    },
    {
      "address": "0010162f",
      "instruction": "SUB RSP,0x30"
    },
    {
      "address": "00101633",
      "instruction": "MOV qword ptr [RBP + -0x18],RDI"
    },
    {
      "address": "00101637",
      "instruction": "MOV qword ptr [RBP + -0x20],RSI"
    },
    {
      "address": "0010163b",
      "instruction": "MOV qword ptr [RBP + -0x28],RDX"
    },
    {
      "address": "0010163f",
      "instruction": "MOV qword ptr [RBP + -0x8],0x0"
    },
    {
      "address": "00101647",
      "instruction": "JMP 0x00101692"
    },
    {
      "address": "00101649",
      "instruction": "MOV RAX,qword ptr [RBP + -0x8]"
    },
    {
      "address": "0010164d",
      "instruction": "LEA RDX,[RAX*0x8]"
    },
    {
      "address": "00101655",
      "instruction": "MOV RAX,qword ptr [RBP + -0x28]"
    },
    {
      "address": "00101659",
      "instruction": "LEA RCX,[RDX + RAX*0x1]"
    },
    {
      "address": "0010165d",
      "instruction": "LEA RAX,[RBP + -0xc]"
    },
    {
      "address": "00101661",
      "instruction": "MOV RDX,RAX"
    },
    {
      "address": "00101664",
      "instruction": "LEA RAX,[0x102098]"
    },
    {
      "address": "0010166b",
      "instruction": "MOV RSI,RAX"
    },
    {
      "address": "0010166e",
      "instruction": "MOV RDI,RCX"
    },
    {
      "address": "00101671",
      "instruction": "MOV EAX,0x0"
    },
    {
      "address": "00101676",
      "instruction": "CALL 0x00101070"
    },
    {
      "address": "0010167b",
      "instruction": "MOV ECX,dword ptr [RBP + -0xc]"
    },
    {
      "address": "0010167e",
      "instruction": "MOV RDX,qword ptr [RBP + -0x18]"
    },
    {
      "address": "00101682",
      "instruction": "MOV RAX,qword ptr [RBP + -0x8]"
    },
    {
      "address": "00101686",
      "instruction": "ADD RAX,RDX"
    },
    {
      "address": "00101689",
      "instruction": "MOV EDX,ECX"
    },
    {
      "address": "0010168b",
      "instruction": "MOV byte ptr [RAX],DL"
    },
    {
      "address": "0010168d",
      "instruction": "ADD qword ptr [RBP + -0x8],0x1"
    },
    {
      "address": "00101692",
      "instruction": "MOV RAX,qword ptr [RBP + -0x8]"
    },
    {
      "address": "00101696",
      "instruction": "CMP RAX,qword ptr [RBP + -0x20]"
    },
    {
      "address": "0010169a",
      "instruction": "JNC 0x001016e0"
    },
    {
      "address": "0010169c",
      "instruction": "MOV RAX,qword ptr [RBP + -0x8]"
    },
    {
      "address": "001016a0",
      "instruction": "LEA RDX,[RAX*0x8]"
    },
    {
      "address": "001016a8",
      "instruction": "MOV RAX,qword ptr [RBP + -0x28]"
    },
    {
      "address": "001016ac",
      "instruction": "ADD RAX,RDX"
    },
    {
      "address": "001016af",
      "instruction": "MOV EAX,dword ptr [RAX]"
    },
    {
      "address": "001016b1",
      "instruction": "MOV EDI,EAX"
    },
    {
      "address": "001016b3",
      "instruction": "CALL 0x00101040"
    },
    {
      "address": "001016b8",
      "instruction": "TEST EAX,EAX"
    },
    {
      "address": "001016ba",
      "instruction": "JZ 0x001016e0"
    },
    {
      "address": "001016bc",
      "instruction": "MOV RAX,qword ptr [RBP + -0x8]"
    },
    {
      "address": "001016c0",
      "instruction": "SHL RAX,0x3"
    },
    {
      "address": "001016c4",
      "instruction": "LEA RDX,[RAX + 0x4]"
    },
    {
      "address": "001016c8",
      "instruction": "MOV RAX,qword ptr [RBP + -0x28]"
    },
    {
      "address": "001016cc",
      "instruction": "ADD RAX,RDX"
    },
    {
      "address": "001016cf",
      "instruction": "MOV EAX,dword ptr [RAX]"
    },
    {
      "address": "001016d1",
      "instruction": "MOV EDI,EAX"
    },
    {
      "address": "001016d3",
      "instruction": "CALL 0x00101040"
    },
    {
      "address": "001016d8",
      "instruction": "TEST EAX,EAX"
    },
    {
      "address": "001016da",
      "instruction": "JNZ 0x00101649"
    },
    {
      "address": "001016e0",
      "instruction": "MOV RAX,qword ptr [RBP + -0x8]"
    },
    {
      "address": "001016e4",
      "instruction": "LEAVE"
    },
    {
      "address": "001016e5",
      "instruction": "RET"
    }
  ],
  "count": 51
}
{
  "program": "CWE127_Buffer_Underread__CWE839_negative_07",
  "instructions": [
    {
      "address": "001016e6",
      "instruction": "PUSH RBP"
    },
    {
      "address": "001016e7",
      "instruction": "MOV RBP,RSP"
    },
    {
      "address": "001016ea",
      "instruction": "MOV EAX,0x1"
    },
    {
      "address": "001016ef",
      "instruction": "POP RBP"
    },
    {
      "address": "001016f0",
      "instruction": "RET"
    }
  ],
  "count": 5
}
{
  "program": "CWE127_Buffer_Underread__CWE839_negative_07",
  "instructions": [
    {
      "address": "001016f1",
      "instruction": "PUSH RBP"
    },
    {
      "address": "001016f2",
      "instruction": "MOV RBP,RSP"
    },
    {
      "address": "001016f5",
      "instruction": "MOV EAX,0x0"
    },
    {
      "address": "001016fa",
      "instruction": "POP RBP"
    },
    {
      "address": "001016fb",
      "instruction": "RET"
    }
  ],
  "count": 5
}
{
  "program": "CWE127_Buffer_Underread__CWE839_negative_07",
  "instructions": [
    {
      "address": "001016fc",
      "instruction": "PUSH RBP"
    },
    {
      "address": "001016fd",
      "instruction": "MOV RBP,RSP"
    },
    {
      "address": "00101700",
      "instruction": "CALL 0x001010b0"
    },
    {
      "address": "00101705",
      "instruction": "MOV EDX,EAX"
    },
    {
      "address": "00101707",
      "instruction": "MOV EAX,EDX"
    },
    {
      "address": "00101709",
      "instruction": "SAR EAX,0x1f"
    },
    {
      "address": "0010170c",
      "instruction": "SHR EAX,0x1f"
    },
    {
      "address": "0010170f",
      "instruction": "ADD EDX,EAX"
    },
    {
      "address": "00101711",
      "instruction": "AND EDX,0x1"
    },
    {
      "address": "00101714",
      "instruction": "SUB EDX,EAX"
    },
    {
      "address": "00101716",
      "instruction": "MOV EAX,EDX"
    },
    {
      "address": "00101718",
      "instruction": "POP RBP"
    },
    {
      "address": "00101719",
      "instruction": "RET"
    }
  ],
  "count": 13
}
{
  "program": "CWE127_Buffer_Underread__CWE839_negative_07",
  "instructions": [
    {
      "address": "0010171a",
      "instruction": "PUSH RBP"
    },
    {
      "address": "0010171b",
      "instruction": "MOV RBP,RSP"
    },
    {
      "address": "0010171e",
      "instruction": "NOP"
    },
    {
      "address": "0010171f",
      "instruction": "POP RBP"
    },
    {
      "address": "00101720",
      "instruction": "RET"
    }
  ],
  "count": 5
}
{
  "program": "CWE127_Buffer_Underread__CWE839_negative_07",
  "instructions": [
    {
      "address": "00101721",
      "instruction": "PUSH RBP"
    },
    {
      "address": "00101722",
      "instruction": "MOV RBP,RSP"
    },
    {
      "address": "00101725",
      "instruction": "NOP"
    },
    {
      "address": "00101726",
      "instruction": "POP RBP"
    },
    {
      "address": "00101727",
      "instruction": "RET"
    }
  ],
  "count": 5
}
{
  "program": "CWE127_Buffer_Underread__CWE839_negative_07",
  "instructions": [
    {
      "address": "00101728",
      "instruction": "PUSH RBP"
    },
    {
      "address": "00101729",
      "instruction": "MOV RBP,RSP"
    },
    {
      "address": "0010172c",
      "instruction": "NOP"
    },
    {
      "address": "0010172d",
      "instruction": "POP RBP"
    },
    {
      "address": "0010172e",
      "instruction": "RET"
    }
  ],
  "count": 5
}
{
  "program": "CWE127_Buffer_Underread__CWE839_negative_07",
  "instructions": [
    {
      "address": "0010172f",
      "instruction": "PUSH RBP"
    },
    {
      "address": "00101730",
      "instruction": "MOV RBP,RSP"
    },
    {
      "address": "00101733",
      "instruction": "NOP"
    },
    {
      "address": "00101734",
      "instruction": "POP RBP"
    },
    {
      "address": "00101735",
      "instruction": "RET"
    }
  ],
  "count": 5
}
{
  "program": "CWE127_Buffer_Underread__CWE839_negative_07",
  "instructions": [
    {
      "address": "00101736",
      "instruction": "PUSH RBP"
    },
    {
      "address": "00101737",
      "instruction": "MOV RBP,RSP"
    },
    {
      "address": "0010173a",
      "instruction": "NOP"
    },
    {
      "address": "0010173b",
      "instruction": "POP RBP"
    },
    {
      "address": "0010173c",
      "instruction": "RET"
    }
  ],
  "count": 5
}
{
  "program": "CWE127_Buffer_Underread__CWE839_negative_07",
  "instructions": [
    {
      "address": "0010173d",
      "instruction": "PUSH RBP"
    },
    {
      "address": "0010173e",
      "instruction": "MOV RBP,RSP"
    },
    {
      "address": "00101741",
      "instruction": "NOP"
    },
    {
      "address": "00101742",
      "instruction": "POP RBP"
    },
    {
      "address": "00101743",
      "instruction": "RET"
    }
  ],
  "count": 5
}
{
  "program": "CWE127_Buffer_Underread__CWE839_negative_07",
  "instructions": [
    {
      "address": "00101744",
      "instruction": "PUSH RBP"
    },
    {
      "address": "00101745",
      "instruction": "MOV RBP,RSP"
    },
    {
      "address": "00101748",
      "instruction": "NOP"
    },
    {
      "address": "00101749",
      "instruction": "POP RBP"
    },
    {
      "address": "0010174a",
      "instruction": "RET"
    }
  ],
  "count": 5
}
{
  "program": "CWE127_Buffer_Underread__CWE839_negative_07",
  "instructions": [
    {
      "address": "0010174b",
      "instruction": "PUSH RBP"
    },
    {
      "address": "0010174c",
      "instruction": "MOV RBP,RSP"
    },
    {
      "address": "0010174f",
      "instruction": "NOP"
    },
    {
      "address": "00101750",
      "instruction": "POP RBP"
    },
    {
      "address": "00101751",
      "instruction": "RET"
    }
  ],
  "count": 5
}
{
  "program": "CWE127_Buffer_Underread__CWE839_negative_07",
  "instructions": [
    {
      "address": "00101752",
      "instruction": "PUSH RBP"
    },
    {
      "address": "00101753",
      "instruction": "MOV RBP,RSP"
    },
    {
      "address": "00101756",
      "instruction": "NOP"
    },
    {
      "address": "00101757",
      "instruction": "POP RBP"
    },
    {
      "address": "00101758",
      "instruction": "RET"
    }
  ],
  "count": 5
}
{
  "program": "CWE127_Buffer_Underread__CWE839_negative_07",
  "instructions": [
    {
      "address": "00101759",
      "instruction": "PUSH RBP"
    },
    {
      "address": "0010175a",
      "instruction": "MOV RBP,RSP"
    },
    {
      "address": "0010175d",
      "instruction": "NOP"
    },
    {
      "address": "0010175e",
      "instruction": "POP RBP"
    },
    {
      "address": "0010175f",
      "instruction": "RET"
    }
  ],
  "count": 5
}
{
  "program": "CWE127_Buffer_Underread__CWE839_negative_07",
  "instructions": [
    {
      "address": "00101760",
      "instruction": "PUSH RBP"
    },
    {
      "address": "00101761",
      "instruction": "MOV RBP,RSP"
    },
    {
      "address": "00101764",
      "instruction": "NOP"
    },
    {
      "address": "00101765",
      "instruction": "POP RBP"
    },
    {
      "address": "00101766",
      "instruction": "RET"
    }
  ],
  "count": 5
}
{
  "program": "CWE127_Buffer_Underread__CWE839_negative_07",
  "instructions": [
    {
      "address": "00101767",
      "instruction": "PUSH RBP"
    },
    {
      "address": "00101768",
      "instruction": "MOV RBP,RSP"
    },
    {
      "address": "0010176b",
      "instruction": "NOP"
    },
    {
      "address": "0010176c",
      "instruction": "POP RBP"
    },
    {
      "address": "0010176d",
      "instruction": "RET"
    }
  ],
  "count": 5
}
{
  "program": "CWE127_Buffer_Underread__CWE839_negative_07",
  "instructions": [
    {
      "address": "0010176e",
      "instruction": "PUSH RBP"
    },
    {
      "address": "0010176f",
      "instruction": "MOV RBP,RSP"
    },
    {
      "address": "00101772",
      "instruction": "NOP"
    },
    {
      "address": "00101773",
      "instruction": "POP RBP"
    },
    {
      "address": "00101774",
      "instruction": "RET"
    }
  ],
  "count": 5
}
{
  "program": "CWE127_Buffer_Underread__CWE839_negative_07",
  "instructions": [
    {
      "address": "00101775",
      "instruction": "PUSH RBP"
    },
    {
      "address": "00101776",
      "instruction": "MOV RBP,RSP"
    },
    {
      "address": "00101779",
      "instruction": "NOP"
    },
    {
      "address": "0010177a",
      "instruction": "POP RBP"
    },
    {
      "address": "0010177b",
      "instruction": "RET"
    }
  ],
  "count": 5
}
{
  "program": "CWE127_Buffer_Underread__CWE839_negative_07",
  "instructions": [
    {
      "address": "0010177c",
      "instruction": "PUSH RBP"
    },
    {
      "address": "0010177d",
      "instruction": "MOV RBP,RSP"
    },
    {
      "address": "00101780",
      "instruction": "NOP"
    },
    {
      "address": "00101781",
      "instruction": "POP RBP"
    },
    {
      "address": "00101782",
      "instruction": "RET"
    }
  ],
  "count": 5
}
{
  "program": "CWE127_Buffer_Underread__CWE839_negative_07",
  "instructions": [
    {
      "address": "00101783",
      "instruction": "PUSH RBP"
    },
    {
      "address": "00101784",
      "instruction": "MOV RBP,RSP"
    },
    {
      "address": "00101787",
      "instruction": "NOP"
    },
    {
      "address": "00101788",
      "instruction": "POP RBP"
    },
    {
      "address": "00101789",
      "instruction": "RET"
    }
  ],
  "count": 5
}
{
  "program": "CWE127_Buffer_Underread__CWE839_negative_07",
  "instructions": [
    {
      "address": "0010178a",
      "instruction": "PUSH RBP"
    },
    {
      "address": "0010178b",
      "instruction": "MOV RBP,RSP"
    },
    {
      "address": "0010178e",
      "instruction": "NOP"
    },
    {
      "address": "0010178f",
      "instruction": "POP RBP"
    },
    {
      "address": "00101790",
      "instruction": "RET"
    }
  ],
  "count": 5
}
{
  "program": "CWE127_Buffer_Underread__CWE839_negative_07",
  "instructions": [
    {
      "address": "00101791",
      "instruction": "PUSH RBP"
    },
    {
      "address": "00101792",
      "instruction": "MOV RBP,RSP"
    },
    {
      "address": "00101795",
      "instruction": "NOP"
    },
    {
      "address": "00101796",
      "instruction": "POP RBP"
    },
    {
      "address": "00101797",
      "instruction": "RET"
    }
  ],
  "count": 5
}
{
  "program": "CWE127_Buffer_Underread__CWE839_negative_07",
  "instructions": [
    {
      "address": "00101798",
      "instruction": "SUB RSP,0x8"
    },
    {
      "address": "0010179c",
      "instruction": "ADD RSP,0x8"
    },
    {
      "address": "001017a0",
      "instruction": "RET"
    }
  ],
  "count": 3
}

