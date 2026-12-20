# Лаборатория SOC. Порядок проверки и воспроизведения

## 1. Действующий стенд

Рабочая папка Windows — `D:\Projects\soc-triage`. Узел Ubuntu — `socadmin@192.168.238.20`. На ВМ рабочая папка `~/lab5`. Все команды Windows ниже выполняются в PowerShell 7.7 из корня репозитория. При несовпадении ключа SSH прекратите подключение и сверьте отпечаток с консолью ВМ. Для нового хоста его можно получить в Ubuntu командой `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`.

```powershell
ssh -o StrictHostKeyChecking=yes socadmin@192.168.238.20 'systemctl is-active Splunkd; cd lab5 && python3 admin.py inventory'
python tests/lab/validate.py datasets/model
python tests/lab/verify.py
./scripts/lab/diagnostic.ps1 -FromVM -Set dev -OutFile evidence/task5/new-dev.json
./scripts/lab/batch.ps1 -Datasets 'pilot','DS-01','DS-02','DS-07' -Tag check2
```

Выбирайте новый тег и новый путь для каждого прогона. Успех отдельной команды не заменяет проверку полей status и rows. Задание unavailable должно завершиться ошибкой, empty должно вернуть ноль при успешном поиске. Для остальных проверок проверяйте SID и сопоставляйте ответы с [матрицей](task5-matrix.md). Если нужен вход без SSH, уберите -FromVM и введите пароль lab_reader в скрытом приглашении. Клиент проверяет сертификат и IP через собственное хранилище корней. Он не добавляет доверие в Windows. Лабораторный CA не публикует CRL. Подмена хоста, корня и перенаправление не разрешены.

Splunk Web — `https://192.168.238.20:8000`. Владелец получает секрет admin из `~/lab5/pki/admin.secret` в приватной сессии socadmin. Секрет lab_reader хранится отдельно в `~/lab5/pki/reader.secret`. Оба файла имеют режим 0600. Не выводите их в общий журнал или на демонстрационный экран. Браузер без доверия лабораторному CA может показывать предупреждение. Используйте отдельный доверенный профиль с проверенным открытым сертификатом либо штатный клиент. Не отключайте проверку. После смены паролей синхронизируйте защищённые файлы ВМ и не помещайте их в Git.

## 2. Сборка и получение данных

```powershell
Push-Location scripts/lab/probe
go build -o "$env:TEMP\soc-lab-probe.exe" .
& "$env:TEMP\soc-lab-probe.exe"
Pop-Location
python scripts/lab/generate.py "docs/Исследование задачи 3.md" datasets/model
python tests/lab/validate.py datasets/model
```

Для новой установки нужны Ubuntu 24.04 x86_64, Python 3.12+, OpenSSH, OpenSSL, tar, sudo, systemd и пакет из [манифеста Enterprise](../datasets/manifests/enterprise.json). Сверьте SHA-256 по ссылке производителя. Установка и первичное принятие условий выполняются с разрешения владельца. Текущую ВМ повторно не устанавливать. Не возвращать снимок для повторной активации Trial.

В новой пустой папке `~/lab5` с режимом 0700 разместите архив, копию исследования № 3 под именем cards.md и каталог lab с подпапками scripts, splunk_app, tests, detections и datasets из проекта. Переносите только файлы проекта, исключив приватные пути, рабочие журналы и .git. Соблюдайте LF. В Ubuntu выполните

```bash
cd ~/lab5
umask 077
cp lab/scripts/lab/*.py lab/scripts/lab/*.sh .
python3 lab/scripts/lab/normalize.py raw normalized --fetch > quality.json
python3 check_package.py splunk-10.9.0.3-ea9017c935fa-linux-amd64.tgz
bash install.sh
bash tls.sh
bash setup.sh
(cd /tmp && sudo -u splunk -H /opt/splunk/bin/splunk start)
```

Последнюю команду выполняет владелец, который читает условия в консоли и принимает решение о лицензии. Установка рассчитана на пустой /opt/splunk и прекращается при обнаружении существующей установки. В setup.sh источник — lab/splunk_app. Для новой машины скопируйте только pki/ca.crt через проверенный SCP в evidence/task5/ca.crt и обновите ожидаемый SHA-256 сертификата в diagnostic.ps1, сверив вывод tls.sh в консоли. Приватный ключ CA остаётся на ВМ. Проверка перед включением службы

```bash
sudo -u splunk -H /opt/splunk/bin/splunk btool check
python3 admin.py inventory
python3 admin.py account
# Только после согласования краткого перезапуска на новой установке
bash boot.sh --approved
systemctl show Splunkd -p User -p UnitFileState -p ActiveState
ss -ltn
```

Убедитесь, что у lab_reader единственная возможность search и четыре разрешённых индекса. В поставляемой конфигурации явно сняты наследуемые по умолчанию возможности записи. Проверьте отрицательные ответы HTTP 403 в диагностике. Привязка Web и management API должна совпадать с host-only. Дополнительный слушатель встроенной базы на 5432 требует изоляции. Для отдельной таблицы nftables предусмотрен firewall.sh, запуск с --approved допустим только после согласования. Он не меняет SSH и не очищает другие таблицы.

Оригиналы Git LFS загружаются по фиксированной ревизии в [attack.json](../datasets/manifests/attack.json), нормализованные строки не включают лишнее содержимое команд. На текущей ВМ они уже находятся в raw и normalized. Проверка старого архива без извлечения — `python3 lab/scripts/lab/archive.py raw/botsv3-legacy.tgz` и `python3 lab/scripts/lab/bucket_names.py raw/botsv3-legacy.tgz`. Не монтируйте архив в Splunk. Для другого выпуска заново сверить лицензию, происхождение, SHA-256 и размер.

## 3. Данные и права оценщика

На новой ВМ генерация закрытых случаев выполняется учётной записью оценщика в закрытом дереве. Публичный seed 505 и 506 воспроизводит dev и pilot. Случайный контрольный seed создаётся один раз внутри review. Для точного повтора нужен тот же закрытый seed. Изменение seed создаёт другую выборку и требует новой версии. Текущие файлы автоматически не перезаписываются.

```bash
cd ~/lab5
umask 077
mkdir -p -m 700 review
python3 lab/scripts/lab/generate.py cards.md sets --private review --freeze lab/datasets/manifests/freeze.json
python3 lab/tests/lab/validate.py sets --review review
```

В текущей ВМ первоначальная генерация выполнена при версии 1.0. Перед первым поиском контроля внесены синтаксические изменения 1.0.2. Сохранены хеши обеих версий. Для повторного прогона использовать актуальные файлы проекта. Проверить, что данные разработки совпали с хешами итоговой версии. Разметку выдают только оценщику. Для проверки пар доступны `review/control_a.jsonl`, `review/control_b.jsonl`, отдельные *.observed.jsonl и их контекст. Не копировать в публичную рабочую область. Оценщик проверяет условия исходных карточек, факты, полноту наблюдения, маршруты и эквивалентность пар. В отдельном акте фиксирует дату, хеши, разногласия, решение и версию. Передача третьим лицам не выполнена.

## 4. Импорт и диагностика

Убедитесь через inventory, что Trial действительна и дневной бюджет достаточен. Для каждого набора повторяется следующий цикл. Изменение индексов, удаление файлов и автоматическая очистка не предусмотрены.

```bash
cd ~/lab5
for ds in recorded dev pilot; do
  bash stage.sh "$ds" && python3 admin.py "$ds" || break
done
python3 admin.py inventory
```

stage.sh переносит разрешённые NDJSON в /var/tmp/soc_lab_inputs с правами 0640. Повторная загрузка сверяет хеш, число строк и уникальность event_id по source. Файл receipts создаётся до вызова oneshot. Если после сбоя данные частичные, остановитесь, проверьте SID, путь, журнал splunkd и квитанцию. Не стирайте её автоматически. Время ожидания включает повторные запросы счётчика. Для снятия метрик одновременно используйте `vmstat -w -t 2 65` на ВМ и `./scripts/lab/measure.ps1 -OutFile evidence/task5/next.csv` на Windows.

В наборе разработки и пилота справочники разделены dataset_id и namespace. Файлы зарегистрированы через transforms.conf. Для задания с историей всегда задаётся абсолютное окно. Пример в контексте приложения soc_lab

```spl
index=lab_auth_model dataset_id="dev" kind=login earliest=1769992800 latest=1771008000
| lookup lab_users dataset_id namespace user_id OUTPUT role privileged
| stats count count(role) AS profiles by status
```

После фиксации правил проверку контрольных входов выполняют тем же циклом с control_a и control_b. Снимки справочников контроля остаются в sets/<набор>/lookups на ВМ. Они не подмешиваются к открытым lookup. При необходимости контекст извлекает оценщик по namespace и cutoff. Весь поток исходных журналов в приложение не передаётся. Проверка из Windows — `./scripts/lab/batch.ps1 -Datasets 'control_a','control_b' -Tag check3`. Для новой сверки внутри отдельной рабочей копии оценщика передайте только четыре JSON с результатами клиента dev, pilot, control_a и control_b под именами final-<набор>.json. Затем выполните `python3 score.py`. Не перезаписывайте зафиксированные наблюдения. При наличии отличий скрипт откажет в замене.

## 5. Проверка доставки

Оригинальный replay уже загружен. Сохранённые ответы можно проверить через verify.py без повторной индексации. Для свежего стенда один раз выполните `python3 replay.py` и `bash stage.sh replay && python3 admin.py replay`. Две независимые серии сдвигаются раздельно, интервалы внутри каждой сохранены. Повторное создание в существующем пути запрещено. Для другого прогона нужны отдельные источник и namespace, отдельное окно и новая квитанция.

1. В Windows из корня проекта запустите `go run scripts/lab/receiver.go`. Приёмник слушает только 192.168.238.1:8001 и завершится через 180 секунд.
2. Убедитесь в точном совпадении allowlist через `sudo -u splunk -H /opt/splunk/bin/splunk btool alert_actions list webhook`. В Ubuntu выполните `python3 schedule.py enable` для актуального replay. Проверьте, что у записи приложения включено расписание и разрешён доступ lab_reader.
3. После получения SID вида scheduler__ выполните `./scripts/lab/batch.ps1 -Datasets replay -Tag testhook -Sid '<SID>'`. При размере страницы 1 требуется две страницы. Сверьте ключи webhook и DET-01, затем воспроизведите повтор командой `python3 repeat.py '<SID>'` до остановки приёмника. Используется фактическая первая строка поиска.
4. Сразу выполните `python3 schedule.py disable` на ВМ. Подтвердите disabled=1, enableSched=0 и action.webhook=0 через btool для LAB5-MULTI. Проверьте завершение приёмника и отсутствие новых запусков. При ошибке выгрузки не оставляйте активное расписание.

Индексы не очищаются. Срок лицензии и остаток диска контролируются перед следующей загрузкой. Браузерный вход, сверка вторым участником и согласование новой контрольной выборки остаются отдельными действиями владельца.
