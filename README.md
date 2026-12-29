# Heimdall

Heimdall은 Python 소스를 실행하지 않고 외부 입력이 명령 실행·SQL·HTTP 요청 같은 민감한 호출에 도달하는지 추적하는 연구·실습용 정적 분석기입니다. 탐지 규칙, 위치, 데이터 전파 경로를 보고합니다.

| 검증 범위 | 관측 결과 |
|---|---|
| 합성 회귀 100건, 최초 → 개선 AST | **F1 60.98% → 80.85%** |
| 별도 보관한 합성 독립 평가 40건, 최초 → 개선 AST | **Accuracy 80% → 100%** |
| 내부 릴리스 검증 | **89/89 통과**, 기존 78건과 CLI 11건 |

독립 평가의 40/40은 정상·위험 짝 20개로 구성한 소규모 합성 표본의 관측치입니다. 외부 라벨 검토 및 실제 운영 성능은 미검증입니다. 공개 ZIP으로는 동봉한 CLI 테스트 11건과 집계 증빙을 확인할 수 있습니다.

기본 실행은 **AST 단독**입니다. CodeBERT, 기존 점수 결합 방식인 Hybrid, 필요한 경우에만 모델을 호출하는 조건부 Hybrid는 명시적으로 선택할 수 있습니다. CodeBERT 점수는 학습된 취약점 분류기의 확률이 아니라, 코드 임베딩과 정의된 위협 설명 사이의 유사도를 가공한 보조 신호입니다. [아키텍처와 데이터 흐름](docs/ARCHITECTURE.md)

## 구조 분석 개선

| 단계 | 최초 버전의 한계와 변경 |
|---|---|
| Phase 2-A | 두 분기를 한 상태에 순차 적용하면서 덮어쓴 값이 도달 가능한 다른 경로까지 지워지던 문제를 수정했습니다. 분기별 상태를 유지하고, 도달 가능한 상태를 변수와 필드 단위로 병합합니다. |
| Phase 2-B | 정제 함수 호출을 이유로 오염 전체를 제거하던 정책을 바꿨습니다. 확인된 `html.escape`의 보호 효과는 선언된 HTML 텍스트 문맥에 한정합니다. |
| Phase 2-C | 모든 인수를 같은 방식으로 검사하던 규칙을 SQL 문장·바인딩 값, HTTP 목적지·본문 같은 인수 역할에 맞춰 수정했습니다. |
| Phase 2-D | AST와 AI의 사례별 기여 및 비용을 비교했습니다. 자동 판정은 AST를 채택했고, 선택적 분석을 위해 모델의 지연 로드와 조건부 실행을 유지했습니다. |

[분기·인수 역할 기술 사례](docs/TECHNICAL_CASES.md)

## 측정 결과

공개 회귀 100건은 정상·위험 50건씩이며, 같은 사례를 단계별로 재실행했습니다. 혼동행렬 순서는 `TP/TN/FP/FN`입니다.

| 단계 | AST 혼동행렬 | AST Accuracy / F1 | 기존 Hybrid F1 |
|---|---|---|---:|
| 최초, Phase 1 | 25/43/7/25 | 68% / 60.98% | 62.65% |
| Phase 2-A | 26/43/7/24 | 69% / 62.65% | 64.29% |
| Phase 2-B | 29/42/8/21 | 71% / 66.67% | 68.18% |
| Phase 2-C | 38/44/6/12 | 82% / 80.85% | 80.85% |
| Phase 2-D | 38/44/6/12 | 82% / 80.85% | 80.85% |

앞선 튜닝에 사용하지 않고 보관한 합성 독립 평가 40건에서는 다음 값이 관측됐습니다. 두 회차는 같은 40건을 역순으로 측정했고, 판정과 점수가 일치했습니다. 아래에 두 번의 표본을 합산하지 않았습니다.

| 방식 | TP/TN/FP/FN | Accuracy | Precision | Recall | F1 | 파일 처리 중 CodeBERT 실행 |
|---|---|---:|---:|---:|---:|---:|
| 최초 AST · 최초 Hybrid | 15/17/3/5 | 80% | 83.33% | 75% | 78.95% | 0/40 · 40/40 |
| 개선 AST | 20/20/0/0 | 100% | 100% | 100% | 100% | 0/40 |
| 개선 Hybrid | 20/20/0/0 | 100% | 100% | 100% | 100% | 40/40 |
| CodeBERT 단독 | 3/14/6/17 | 42.5% | 33.33% | 15% | 20.69% | 40/40 |
| 조건부 Hybrid | 20/20/0/0 | 100% | 100% | 100% | 100% | 20/40 |

개선 AST와 개선 Hybrid는 각각 미탐 5건과 오탐 3건을 해소했습니다. 이 8건은 분기·조기 반환의 두 패턴에 집중됐습니다. 회귀 100건에서도 기존 Hybrid는 AST에 정탐을 추가하지 않았습니다. 독립 평가의 초회 40건 처리 시간은 개선 AST **10.6 / 18.5 ms**, 개선 Hybrid **5,117.7 / 8,507.9 ms**, 조건부 Hybrid **3,065.4 / 3,103.7 ms**였습니다. 수치는 순방향 / 역방향 순이며, 동일 Windows CPU와 로컬 모델 캐시를 사용했습니다. 비용 표에는 모델 초기화, Warm 중앙값·P95, 실제 코드 및 앵커 forward 횟수가 따로 기록돼 있습니다. [단계별 CSV](evidence/phase-timeline.csv) · [독립 평가 CSV](evidence/independent-summary.csv) · [유형별 지표·혼동행렬 JSON](evidence/independent-summary.json)

Phase 2-D에서 조건부 Hybrid는 기존 Hybrid보다 초회 전체 처리 시간이 **43.5–44.4% 감소**했습니다. 이 시간의 범위는 개발 36건과 회귀 100건을 합한 136건이며, 두 실행에서 모드와 사례 순서를 반대로 했습니다. 회귀 100건만 놓고 보면 코드 forward는 100회에서 50회로 줄었습니다. [Phase 2-D 비용 집계 CSV](evidence/phase2d-costs.csv) · [계측 범위와 출처 JSON](evidence/phase2d-costs.json)

**해석 범위** — 독립 세트에는 20개의 정상·위험 짝이 있고 유형마다 위험 사례가 4건입니다. 외부 블라인드 라벨 검토와 통계적 유의성 검정은 시행하지 않았습니다. 실제 애플리케이션, 운영 환경, GPU 성능은 검증하지 않았습니다. `40/40`은 해당 합성 표본의 관측치입니다. 공개 회귀 결과와 독립 결과는 합산하지 않았으며, 릴리스에서 보관 데이터를 다시 돌린 검증은 회귀 확인으로 기록했습니다.

## 실행

Python 3.10 이상에서 AST 모드는 표준 라이브러리로 실행할 수 있습니다. 검토 ZIP을 푼 디렉터리 또는 소스 루트에서 실행합니다.

```powershell
$env:PYTHONPATH = (Resolve-Path src).Path
python -m heimdall --file demo/sample.py
python -m heimdall --file demo/sample.py --json --pretty
```

설치형 명령이 필요하면 별도 가상환경에서 저장소 루트의 `python -m pip install .` 또는 `python -m pip install -r requirements.txt`로 기본 패키지를 설치한 뒤 `heimdall --file demo/sample.py`를 사용합니다. 설치했거나 위와 같이 `PYTHONPATH`를 설정했다면 `python scripts/analyze.py --file demo/sample.py`도 같은 CLI를 실행합니다. AI 모드는 선택 의존성 `python -m pip install '.[ai]'`와 로컬 Hugging Face 캐시의 `microsoft/codebert-base` 리비전 `3b0952feddeffad0063f274080e3c23d75e7eb39`가 필요합니다. 릴리스 CLI는 모델을 로컬 캐시에서만 불러옵니다.

```powershell
python -m heimdall --mode codebert --file demo/sample.py --json
python -m heimdall --mode hybrid --file demo/sample.py --json
python -m heimdall --mode conditional --file demo/sample.py --json
```

`--mode` 생략 시 `ast`입니다. 결과의 `decision`은 `positive`, `negative`, `error`입니다. 성공적으로 분석한 파일의 종료 코드는 `0`, 인수·입력·구문 오류는 `2`, 모델 또는 실행 오류는 `3`입니다. `negative`는 해당 정책의 판정이며 안전성 인증을 의미하지 않습니다. 기존 Hybrid JSON의 `risk_index`, `semantic`, `structural`, `weights`, `notes`를 보존했습니다. 사용하지 않은 신호는 `null`로 표시합니다.

## 테스트와 증빙 검증

```powershell
$env:PYTHONPATH = (Resolve-Path src).Path
python -B -m unittest discover -s tests -v
python -B tools/verify_evidence.py
```

위 명령은 동봉한 CLI 테스트 11건과 집계 증빙의 스키마·해시 검증을 실행합니다. 기존 내부 테스트 78건 전체, 평가 원문·라벨 및 원시 측정 로그는 ZIP 밖에 보관합니다. 따라서 ZIP만으로 전체 89건이나 평가 점수의 재실행까지 재현할 수는 없습니다. [검증 보고서](docs/VALIDATION.md) · [공개 파일 목록](PUBLIC_FILES.txt) · [변경 내역](docs/RELEASE_NOTES.md)

## 기여와 라이선스

프로젝트 소유자는 평가 범위와 단계별 우선순위를 지정하고 검증 결과를 승인했으며, AST 단독 자동 판정을 최종 선택했습니다. ChatGPT/Codex는 승인된 범위에서 코드 수정, 테스트·벤치마크 자동화, 증빙 정리와 문서 초안 작성을 보조했습니다. 이 문서는 확인 가능한 역할만 기록합니다.

기준 Git 이력에서 명시적인 프로젝트 라이선스 부여 문서를 확인하지 못했습니다. 이 소스 번들은 공개 승인 전 검토용입니다. 외부 애플리케이션 코드·원시 평가 사례·모델 가중치는 동봉하지 않았습니다. 공개 여부 및 라이선스는 소유자 검토 항목입니다.
