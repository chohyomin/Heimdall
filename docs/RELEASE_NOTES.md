# v0.2.0rc1 공개 후보 변경 내역

- AST를 CLI 기본 모드로 변경하고 PyTorch·transformers를 선택 의존성으로 이동했습니다. 기존 `HeimdallCore` 및 엔진 import 경로는 유지했습니다.
- `python -m heimdall`, 설치형 `heimdall`, 호환 스크립트에 동일한 실행 경로를 연결했습니다. Hybrid JSON은 분석 결과 한 번을 직렬화하며, 구문·입력·모델 실행 실패는 오류 코드와 함께 기록합니다.
- 데이터 흐름 로직, 정제 문맥, 민감 인수 규칙, 앵커, 가중치와 임곗값은 Phase 3에서 검증한 후보를 유지했습니다. AI 모드의 CLI는 확인된 리비전의 로컬 CPU 캐시를 사용합니다.

## 공개 검토 목록

| 포함 범위 | 내용 |
|---|---|
| `src/`, `scripts/analyze.py`, `pyproject.toml`, `requirements.txt` | 릴리스 소스, 세 명령 진입점, 빌드와 기본 설치 설정 |
| `demo/`, `tests/`, `tools/` | 정상 데모, CLI 테스트, 증빙 확인 도구 |
| `README.md`, `SECURITY.md`, `docs/` | 공개용 설명, 아키텍처, 사례, 검증 보고서 |
| `evidence/`, `.gitignore`, `.gitattributes`, `PUBLIC_FILES.txt`, `SHA256SUMS.txt` | 집계 계측, 제외 규칙, LF 체크아웃 설정, 공개 목록과 무결성 목록 |

기존 취약 예제는 정상 데모 `demo/sample.py`로 대체했습니다. 기존 `.env.example`, `data/README.md`, `models/README.md`, `scripts/scan_secrets.py`는 내부에 유지합니다. 원시 평가 코드와 레이블, 전체 내부 테스트, 외부 취약 애플리케이션, Git 메타데이터, 환경 설정, 실행 로그, 가상환경, 모델 캐시와 가중치는 공개 후보에서 제외했습니다.

Git 기준 `1bc75f1ba0653ea980dc6782c6a4f52ad28b223e`와 당시의 GitHub `main`이 일치했습니다. 확인한 이력의 커밋은 `6c9b27a`, `1f55dba`, `1bc75f1`입니다. 해당 트리·이력에서 `LICENSE` 또는 `COPYING` 문서를 확인하지 못했습니다. 기존 README의 연구·교육 목적 안내는 명시적인 라이선스 선언으로 취급하지 않았습니다. 라이선스 및 공개 권한은 소유자 확인 대기 상태입니다.
