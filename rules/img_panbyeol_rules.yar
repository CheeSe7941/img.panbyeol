/*
  img.panbyeol 기본 YARA 규칙.
  이 파일의 규칙은 모두 휴리스틱·테스트 규칙이다 (classification 이 malware_confirmed 가 아니다).
  일치하더라도 악성코드 확정이 아니라 "취약 의심" 근거로만 기록된다.

  악성코드 확정 규칙을 추가하려면:
    1) 관리자가 규칙을 검토하고 meta 에 classification = "malware_confirmed" 를 명시한다.
    2) rules/approved_rules.json 에 {"규칙파일명": "규칙 파일의 SHA-256"} 을 등록한다.
  두 조건이 모두 맞아야 확정 탐지(Critical)로 처리된다.
*/

rule IMGPANBYEOL_Trailing_Test_Marker
{
    meta:
        description = "Mutation Lab 이 만든 무해한 종료부 테스트 문자열"
        classification = "test_marker"
        cause_group = "trailing_data"
        version = "1"
    strings:
        $marker = "IMGPANBYEOL-TRAILING-TEST:"
    condition:
        $marker
}

rule IMGPANBYEOL_Script_Text_In_Image
{
    meta:
        description = "이미지 파일 안에 스크립트 형태의 텍스트가 있음 (휴리스틱, 오탐 가능)"
        classification = "heuristic"
        cause_group = "script_text"
        version = "2"
    strings:
        $a = "<script" nocase
        $b = "<?php" nocase
        $c = "powershell -" nocase
    condition:
        any of them
}
