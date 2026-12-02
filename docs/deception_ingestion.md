# OT decoy and network alert ingestion

Aegis-ON accepts a small normalized event contract at `POST /api/v1/ingest/deception`. A collector must be registered in the console and send its collector ID, collector credential, and a unique `Idempotency-Key`.

This first integration slice handles two observations:

- `source_type: "conpot"`, `event_type: "interaction"` for an interaction with an ICS/SCADA decoy.
- `source_type: "suricata"`, `event_type: "alert"` for a Suricata EVE alert.

Required fields are `event_id`, `timestamp` (with a timezone), `sensor_id`, `source_type`, `event_type`, `source_ip`, `destination_ip`, `destination_port`, and `protocol`. Optional fields are `source_port`, `service`, `signature_id`, `signature`, and `severity`. Suricata alerts require a signature and severity from 1 to 4. Unknown fields are rejected. Do not send packet payloads, commands, usernames, credentials, cookies, or arbitrary vendor records.

Conpot and T-Pot output fields can vary by deployment, so a sensor-side adapter must map the observed event into this contract. For Suricata, `scripts/collect_suricata_eve.py` reads EVE JSONL, selects alert fields, and drops all other fields before sending; it does not tail the file or execute rules. The API stores only the allowlisted, PII-screened metadata, groups asset observations by pseudonymous sensor ID, hashes event identity for cross-batch duplicate handling, and keeps the normal analyst review flow. A decoy hit or signature match is an investigation signal, not proof of compromise. This route does not execute Suricata rules or block traffic.

## Local fictional demonstration

Register a collector named `ot-decoy-demo` in the console and save its one-time credential. With Aegis-ON running locally:

```bash
export AEGIS_COLLECTOR_TOKEN='registered-collector-secret'
python scripts/collect_deception_demo.py
```

The bundled events use documentation-only IP ranges and represent a fictional Modbus interaction followed by a fictional Suricata alert. The sender connects only to `127.0.0.1`; the demo does not start Conpot, Suricata, or any attack traffic. Use an isolated lab network for a live sensor, separate it from production PLCs, and do not expose its management interface to the Internet.

## Suricata EVE JSONL

For a registered Suricata collector, set its one-time credential and pass a local EVE file. Only alert records and the fields listed above are transmitted; other EVE fields are discarded.

```bash
export AEGIS_COLLECTOR_TOKEN='registered-collector-secret'
python scripts/collect_suricata_eve.py --input /var/log/suricata/eve.json \
  --collector-id suricata-collector --sensor-id ot-nids-01
```

## T-Pot 로그 연결

T-Pot의 [Conpot 이미지](https://github.com/telekom-security/tpotce/blob/master/docker/conpot/Dockerfile)가 사용하는 JSON 로거(Conpot commit `31b1f7d273ee4f8c121eb59dcfce4ec2cb35e612`)를 지원한다. 각 줄의 세션 UUID, UTC 시작 시각, 서비스와 양 끝 주소·포트로 관찰을 만든다. 같은 세션의 요청과 종료 줄은 하나의 관찰로 집계한다. EVE에서는 alert 레코드만 보낸다.

분석가 화면에서 수집기를 등록하고 발급받은 자격 증명을 해당 프로세스의 `AEGIS_COLLECTOR_TOKEN` 환경 변수로 설정한다. 서버와 수집기는 같은 호스트에서 실행하며 아래 port를 실제 API 포트로 바꾼다. 입력 파일을 한 번 읽거나 표준 입력으로 이어 받을 수 있다.

```bash
python3 scripts/collect_sensor_log.py --source conpot --input /path/to/conpot_guardian_ast.json --sensor-id ot-01 --collector-id ot-collector --port 8000
tail -n +1 -F /path/to/eve.json | python3 scripts/collect_sensor_log.py --source suricata --sensor-id ids-01 --collector-id ids-collector --port 8000
```

두 소스 모두 표준 입력을 지원한다. 중단 후에는 보존된 파일부터 다시 읽는다. 전송한 이벤트와 동일한 내용의 재시도는 서버가 중복 처리한다. 읽기 또는 전송에 실패하면 줄 번호와 오류 종류를 출력하고 종료한다. 회전되어 별도 보관된 파일은 시간순으로 먼저 읽는다.

## ThreatDefence 규칙 실행

공식 [v2.12.0 배포본](https://github.com/ThreatDefence/agentic-attack-detections/releases/tag/v2.12.0)의 high/medium Suricata 팩을 사용한다. 아래 명령은 새 디렉터리에서 다운로드하고 검증한다.

```bash
curl -fL -o agentic.rules https://github.com/ThreatDefence/agentic-attack-detections/releases/download/v2.12.0/agentic-attack-detections.rules
echo 'b19a06ae5156ceaf49af11994786e7fefcd153ecf421dd42172dbc4b3d2945b7  agentic.rules' | shasum -a 256 -c -
```

센서에서는 기존 Suricata 설정의 `rule-files`에 검증한 파일의 절대 경로를 추가한다. 오프라인 검토는 아래처럼 별도 출력 디렉터리에서 수행할 수 있다. 생성된 `eve.json`을 위의 수집기에 전달한다.

```bash
mkdir -p sensor-output
suricata -T --init-errors-fatal -S "$PWD/agentic.rules" -l sensor-output
suricata --runmode single -r /path/to/authorized.pcap -S "$PWD/agentic.rules" -l sensor-output
```

Aegis-ON 서버 시작 시 `AEGIS_THREATDEFENCE_RULES`에 같은 파일의 절대 경로를 지정한다. 백엔드는 파일 해시와 경보의 SID·규칙 메시지가 모두 일치하면 ThreatDefence 탐지로 표시한다. 파일이 없거나 다르면 일반 Suricata 경보로 보존한다. 저장된 Replay 사례와 수집된 센서 이벤트는 서로 다른 데이터다.
