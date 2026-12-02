# kisa-infra-audit

[![test](https://github.com/9u4a/kisa-infra-audit/actions/workflows/test.yml/badge.svg)](https://github.com/9u4a/kisa-infra-audit/actions/workflows/test.yml)
[![license](https://img.shields.io/badge/license-MIT-green)](LICENSE)

KISA 「주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드」(2026판) 기준 자동 진단·조치 도구입니다.

## 개요

6개 분야 **239개 항목**을 진단하고, 가능한 항목은 **백업·원복이 되는 자동 조치**까지 합니다.

- **대상 무설치**: 대상 서버는 OS 기본 도구만 씁니다(POSIX sh / PowerShell 5.1).
- **진단과 조치 분리**: 진단(`run`)은 읽기만 합니다. 조치(`fix`)는 미리보기 → `--apply` → `--rollback` 순서입니다.
- **가이드 원문 기준**: 항목명·판단기준·조치방법은 가이드 원문을 따릅니다.

> 운영 서버에 쓰기 전에 [KNOWN_ISSUES.md](KNOWN_ISSUES.md)를 확인하세요.
> 진단은 root/관리자 권한으로 실행해야 합니다. 권한이 없어 확인하지 못한 항목은 ERROR로 표시됩니다.

## 기능

| 분야 | 항목 | 진단 대상 | 자동 조치 |
|---|---|---|---|
| [Unix](./01_unix) | 67 | Linux(rhel·debian 계열), Solaris/AIX/HP-UX 일부 | 58 |
| [Windows 서버](./02_windows) | 64 | Windows Server | 48 |
| [웹](./03_web) | 26 | Apache·Nginx·Tomcat·IIS | 18 (IIS 17) |
| [네트워크](./05_network) | 38 | Cisco IOS 설정 파일 | 조치 명령어 생성 |
| [PC](./07_pc) | 18 | Windows 10/11 | 11 |
| [DBMS](./08_dbms) | 26 | MySQL·PostgreSQL·Oracle·MSSQL | 지원 |

결과는 `output/<호스트>_<분야번호>_<시각>/`에 **HTML 보고서**·JSON·CSV로 저장됩니다.
여러 호스트 결과 병합, 정책 파일 기반 무인 조치, 조치 결과 보고서도 지원합니다.

## 사용법

**설치**
1. [Releases](https://github.com/9u4a/kisa-infra-audit/releases/latest)에서 **Source code (zip)**를 받습니다.
2. 압축을 풀어 대상 서버에 폴더째 복사합니다. 별도 설치는 필요 없습니다.

**진단** — 한 서버에서 해당하는 분야를 한 번에 진단합니다.
```sh
sudo sh audit.sh        # Linux: Unix + 웹 + DBMS(감지된 경우)
```
```powershell
.\audit.ps1             # Windows(관리자 PowerShell): Windows + PC + IIS + MSSQL
```
Windows에서 스크립트가 막히면 [docs/USAGE.md](docs/USAGE.md#windows-server)의 실행 정책 안내를 보세요.

**조치** — 진단 결과를 넣어 실행하며, 기본은 미리보기만 합니다.
```sh
sh 01_unix/fix.sh -r output/<host>_01_<시각>/result.json            # 미리보기
sh 01_unix/fix.sh -r <result.json> -i U-01,U-16 --apply             # 지정 항목만 적용
sh 01_unix/fix.sh --rollback output/<host>_01_fix_<시각>/            # 원복
```

분야별 명령·옵션은 [docs/USAGE.md](docs/USAGE.md), 검증한 환경과 테스트 방법은
[docs/VERIFICATION.md](docs/VERIFICATION.md)에 있습니다.

## 변경 이력

버전별 변경사항은 [CHANGELOG.md](CHANGELOG.md)와 [Releases](https://github.com/9u4a/kisa-infra-audit/releases)에 있습니다.

## 라이선스 · 출처

- 코드: MIT License ([LICENSE](./LICENSE)), 출처 고지 [NOTICE](./NOTICE)
- 근거 문서: 한국인터넷진흥원(KISA) 「주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드」(2026판).
  저작권은 KISA에 있으며, 이 저장소는 가이드 PDF를 재배포하지 않습니다.
