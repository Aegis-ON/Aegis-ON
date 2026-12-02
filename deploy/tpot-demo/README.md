# T-Pot 출품 시연

이 Mac에서 저장소 루트의 `./demo`를 실행하고 [관제 개요](http://127.0.0.1:8766/)에 로그인한다. 기존 분석가 계정이 그대로 작동한다. 처음 설치하는 다른 Mac은 Python 3과 Multipass를 준비한 뒤 `./demo install`을 한 번 실행한다. 최초 설치에는 인터넷 연결이 필요하다.

| 명령 | 동작 |
| --- | --- |
| `./demo` | 전용 VM, 센서, API, 파일 수집기, Mac의 로컬 접속 경로를 시작한다. |
| `./demo event` | VM의 Conpot에 일반 HTTP 요청을 한 번 보낸다. 이벤트 메뉴에서 최신 Conpot 세션과 Suricata 규칙 3813241을 확인한다. 같은 클라이언트 IP의 요청은 Conpot이 같은 세션으로 묶을 수 있다. |
| `./demo status` | 세 컨테이너와 세 systemd 서비스의 상태를 출력한다. |
| `./demo stop` | 로컬 접속을 닫고 전용 VM을 종료한다. |
| `./demo verify` | 이 시연 VM에서 수집기를 일시 정지하고 두 활성 로그를 강제 회전시킨다. 새 HTTP 요청, 압축본 재수집, 재시작 후 UI API의 이벤트·탐지 연결을 검사하고 수집기를 다시 켠다. |
| `./demo install` | 현재 소스·프론트 번들·서비스 설정을 VM에 적용한다. 기존 DB와 계정은 보존한다. |

**저장 위치.** VM 이름은 `aegis-tpot-demo`이다. Ubuntu의 `/home/ubuntu/aegis-demo/state/`에 이력 DB, 로그인 세션 DB, 분석가 로그인 파일, 수집기 토큰과 읽은 위치가 있다. 원본 로그는 `/opt/aegis-tpot/data/{conpot,suricata}/log/`에 있다. Mac의 `.aegis-demo/`는 비공개 SSH 키와 이 기기에서 이전한 시점의 백업을 담으며 Git에서 제외한다. 최신 이력은 VM에 저장되므로, VM을 영구 삭제하기 전에는 별도로 백업한다. 최초 생성된 로그인은 `multipass exec aegis-tpot-demo -- cat /home/ubuntu/aegis-demo/state/local-login.txt`로 로컬에서 확인할 수 있다.

**배포 범위.** [T-Pot 공식 구성](https://github.com/telekom-security/tpotce/blob/9c3ae4aea976a63ef1f655598a4383c0cb7e140c/docker-compose.yml)의 세 서비스와 공식 24.04.1 이미지 digest를 고정했다. 시연은 Conpot 기본 템플릿의 HTTP 포트와 해당 트래픽을 보는 Suricata에 한정한다. 관리 UI와 시연용 HTTP 포트는 루프백에 바인딩한다. Suricata는 Conpot과 네트워크 네임스페이스를 공유하며 고정한 ThreatDefence 규칙을 읽는다.

**회전 복구 범위.** 수집기는 완성된 JSON 줄을 전송한 뒤 SQLite에 읽은 위치를 기록한다. 파일이 바뀌면 남은 활성 파일과 보관된 번호·날짜 기반 회전 파일(plain/gzip)을 확인한다. 네트워크 오류 후 재송신에는 같은 멱등 키를 사용한다. T-Pot의 `copytruncate`가 복사와 파일 비우기 사이에 잃은 원본이나 이미 삭제된 보관본은 복구할 수 없다. 검증은 실제로 파일에 남은 고유 이벤트를 기준으로 한다.
