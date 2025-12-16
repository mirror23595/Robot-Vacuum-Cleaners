import re
from pathlib import Path

# TLS 평문 덤프 파일에서 JSON 블록만 뽑아내어,
# 중괄호 기준으로 간단하게 예쁘게(들여쓰기) 정렬해 주는 스크립트입니다.
# - format_json_curly_only_fixed: 중괄호만 들여쓰기 정렬, 대괄호는 깊이만 추적
# - extract_balanced_json_blocks: 중괄호 균형 기준으로 JSON 블록 추출
# - process_medusa_tls: 바이너리 덤프 파일을 읽어 JSON 블록을 분리·정렬 후 저장


def format_json_curly_only_fixed(raw_json: str, indent_unit: int = 2) -> str:
    """중괄호만 들여쓰기 정렬, 대괄호 무시, 줄 시작 보정"""
    result = []
    indent = 0            # 현재 중괄호 기준 들여쓰기 깊이
    in_string = False     # 문자열("...") 내부 여부
    escape = False        # 백슬래시 이스케이프 상태 여부
    inside_square = 0     # 대괄호([, ]) 내부 깊이 (배열 안에서는 줄바꿈 최소화)

    i = 0
    while i < len(raw_json):
        char = raw_json[i]

        # 문자열 시작/종료 처리 (이스케이프된 " 는 무시)
        if char == '"' and not escape:
            in_string = not in_string
        # 백슬래시 처리: 다음 문자 이스케이프 여부 결정
        if char == '\\' and not escape:
            escape = True
        else:
            escape = False

        # 문자열 내부에서는 그대로 추가하고, 포매팅 로직은 건너뜀
        if in_string:
            result.append(char)
            i += 1
            continue

        # 대괄호 깊이 추적 (배열 내부 여부)
        if char == '[':
            inside_square += 1
        elif char == ']':
            inside_square = max(0, inside_square - 1)

        # 중괄호 여는 경우: 현재 위치에 '{' 추가 후 들여쓰기 한 줄 개행
        if char == '{':
            result.append(char)
            indent += 1
            result.append('\n' + ' ' * (indent * indent_unit))
        # 중괄호 닫는 경우: 먼저 들여쓰기 한 줄 개행 후 '}' 추가
        elif char == '}':
            indent -= 1
            result.append('\n' + ' ' * (indent * indent_unit) + char)
        # 콤마인 경우: 콤마 뒤를 기준으로 줄을 끊고 들여쓰기 (단, 배열 내부는 줄 유지)
        elif char == ',':
            result.append(char)
            if inside_square == 0:
                result.append('\n' + ' ' * (indent * indent_unit))
        # key": 값 구조에서 ':' 뒤에 공백 하나 삽입
        elif char == ':' and raw_json[i-1] == '"':
            result.append(': ')
        else:
            # 그 외 문자들은 그대로 추가
            result.append(char)
        i += 1

    return ''.join(result)


def extract_balanced_json_blocks(text: str):
    """
    중괄호 균형에 따라 JSON 블록을 추출하되,
    중괄호 닫힘 이후 ','로 이어지는 블록도 이어붙임

    예)
    {"a":1},{"b":2}
    와 같이 붙어 있으면 하나의 블록처럼 이어서 잡을 수 있도록 처리
    """
    blocks = []
    i = 0
    while i < len(text):
        # 현재 위치가 '{' 가 아니면 다음 문자로 이동
        if text[i] != '{':
            i += 1
            continue

        depth = 0          # 중괄호 깊이 (0이 되면 하나의 블록 종료)
        start = i          # 블록 시작 위치
        in_string = False
        escape = False
        while i < len(text):
            char = text[i]

            # 문자열 처리
            if char == '"' and not escape:
                in_string = not in_string
            if char == '\\' and not escape:
                escape = True
            else:
                escape = False

            # 문자열 밖에서만 중괄호 깊이 계산
            if not in_string:
                if char == '{':
                    depth += 1
                elif char == '}':
                    depth -= 1

            i += 1
            if depth == 0:
                # 하나의 JSON 블록이 끝난 시점에서,
                # 이어서 , "key": { 로 시작하는 패턴이 있는지 확인
                post_match = re.match(r',\s*"[^"]+"\s*:\s*\{', text[i:])
                if post_match:
                    # ',' 포함되도록 인덱스를 옮겨서 다음 블록까지 이어서 파싱
                    i += post_match.start() + 1  # ',' 한 글자 포함
                    continue
                break

        # start ~ i 직전까지를 하나의 블록으로 저장
        blocks.append(text[start:i])

    return blocks


def process_medusa_tls():
    """
    Medusa TLS 평문 덤프 파일(2612__tls_plain.bin)을 읽어서
    - 내부에서 JSON 블록을 찾아내고
    - 중괄호 기준으로 예쁘게 포맷팅한 뒤
    - out_2612__tls_plain.bin 으로 텍스트 파일로 저장
    """
    input_path = Path("2612__tls_plain.bin")
    output_path = Path("out_2612__tls_plain.bin")

    # 1) 바이너리 파일 읽기
    binary = input_path.read_bytes()
    try:
        # 기본적으로 UTF-8 로 디코딩 시도
        text = binary.decode("utf-8")
    except UnicodeDecodeError:
        # UTF-8 실패 시 latin-1 로 fallback
        text = binary.decode("latin-1")

    # 결과 저장용 리스트
    segments = []
    cursor = 0  # 현재까지 처리한 텍스트 위치 인덱스

    # 전체 텍스트에서 '{' 위치를 순차적으로 탐색하며 JSON 블록 찾기
    for match in re.finditer(r'\{', text):
        start = match.start()
        # 이미 처리한 커서 이전 위치면 스킵
        if start < cursor:
            continue

        # 현재 커서~블록 시작 사이의 텍스트(접두부)
        prefix = text[cursor:start].strip()
        # 블록 시작 이후 서브텍스트
        subtext = text[start:]
        # 서브텍스트에서 중괄호 균형 기준으로 JSON 블록 추출
        blocks = extract_balanced_json_blocks(subtext)
        if not blocks:
            # 더 이상 블록이 없으면 종료
            break

        # 가장 첫 번째 블록만 사용
        json_block = blocks[0]
        end = start + len(json_block)

        # JSON 블록 포맷팅(중괄호 기준 예쁘게 정렬)
        formatted = format_json_curly_only_fixed(json_block)
        # 앞부분 접두부와 합쳐서 세그먼트로 저장 (양쪽 공백 제거)
        segments.append(f"{prefix}{formatted}".strip())
        # 커서를 현재 블록 끝으로 이동
        cursor = end

    # 마지막 JSON 블록 이후에 남은 데이터가 있으면 그대로 추가
    if cursor < len(text):
        segments.append(text[cursor:].strip())

    # 세그먼트들을 빈 줄(2줄)로 이어붙여 최종 출력 문자열 생성
    final_output = "\n\n".join(segments)

    # 결과를 출력 파일로 저장
    with open(output_path, "w", encoding="utf-8") as f:
        f.write(final_output)

    print(f"✅ 출력 완료: {output_path.resolve()}")


# 스크립트 직접 실행 시에만 동작하도록 구성
if __name__ == "__main__":
    process_medusa_tls()
