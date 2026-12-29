# 시스템 아키텍처 및 데이터 흐름

```mermaid
flowchart TD
    Input[Python 소스 파일] --> Read[CLI 입력 검증 및 문자열 읽기]
    Read --> Mode{선택 모드}
    Mode -->|기본 AST| AST[구조 분석 및 오염 추적]
    Mode -->|CodeBERT| AI[로컬 캐시 모델과 위협 앵커]
    Mode -->|Hybrid| Both[구조 분석과 모델 점수 결합]
    Mode -->|조건부 Hybrid| Gate[AST 결과와 파일의 구문 단서]
    Gate -->|AST finding 또는 게이트 미충족| Output[판정과 텍스트·JSON]
    Gate -->|추론 대상| AI
    AST --> Output
    AI --> Output
    Both --> Output
    Read -->|입력·구문 오류| Error[오류 상태 및 비정상 종료 코드]
    AI -->|모델 또는 실행 오류| Error
```

구조 분석은 AST의 입력 출처에서 시작하는 오염 라벨을 변수·필드·함수 경계에 따라 추적합니다. 분기 종료 시 후속 코드에 도달 가능한 상태를 병합하며, 민감 호출에서 인수 역할과 정제 효과의 문맥을 확인합니다. 결과는 규칙·위치·심각도와 `extra.paths` 전파 근거를 포함합니다. 분석 대상 코드는 실행하지 않습니다.

조건부 Hybrid는 구조 finding이 나오면 즉시 양성 판정을 반환합니다. finding이 없을 때 인식된 민감 API와 입력 구문이 모두 보이면 모델을 지연 초기화합니다. 이 구문 단서만으로 두 요소 사이의 데이터 흐름을 입증하지 않습니다. 모델이 실행된 경우 기존 Hybrid와 같은 0.55/0.45 가중치의 결합식을 사용하지만, 조건부 임곗값은 별도로 사전 동결한 값을 사용합니다.

AST 모드는 `torch`, `transformers`, 모델 캐시 라이브러리를 가져오지 않습니다. 기존 Hybrid Python API는 `from heimdall import HeimdallCore`로 유지합니다. CLI는 기존 Hybrid 결과를 한 번만 계산해 텍스트 또는 JSON으로 직렬화합니다.
