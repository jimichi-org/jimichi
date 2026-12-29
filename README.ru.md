<p align="center"><picture>
  <source media="(prefers-color-scheme: dark) and (min-width: 768px) and (prefers-reduced-motion: no-preference)" srcset="docs/img/readme/banner-ru-dark.svg">
  <source media="(prefers-color-scheme: dark) and (min-width: 768px)" srcset="docs/img/readme/banner-ru-dark.svg#still">
  <source media="(prefers-color-scheme: dark) and (prefers-reduced-motion: no-preference)" srcset="docs/img/readme/banner-ru-dark-narrow.svg">
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/readme/banner-ru-dark-narrow.svg#still">
  <source media="(max-width: 767px) and (prefers-reduced-motion: no-preference)" srcset="docs/img/readme/banner-ru-light-narrow.svg">
  <source media="(max-width: 767px)" srcset="docs/img/readme/banner-ru-light-narrow.svg#still">
  <source media="(prefers-reduced-motion: reduce)" srcset="docs/img/readme/banner-ru-light.svg#still">
  <img src="docs/img/readme/banner-ru-light.svg" width="100%" alt="jimichi: сообщения, которые не выдают, кто с кем говорит, цель исследовательского прототипа на локальном стенде. Щит: входит рывками, выходит ровно">
</picture></p>

<p align="center">
  <a href="https://jimichi.org">jimichi.org</a> · <a href="#что-показывают-измерения">Результаты</a> · <a href="#документация">Документация</a> · <a href="README.md">English</a> | Русский
</p>

<p align="center">
  <a href="https://github.com/jimichi-org/jimichi/actions/workflows/ci.yml"><img src="https://github.com/jimichi-org/jimichi/actions/workflows/ci.yml/badge.svg" alt="ci"></a>
  <a href="https://github.com/jimichi-org/jimichi/releases/latest"><img src="https://img.shields.io/github/v/release/jimichi-org/jimichi" alt="release"></a>
  <a href="https://doi.org/10.5281/zenodo.23001699"><img src="https://zenodo.org/badge/DOI/10.5281/zenodo.23001699.svg" alt="DOI"></a>
</p>

Шифрование закрывает то, что вы говорите. jimichi занимается остальным, кто с кем говорит и когда, и содержит атаку, которая измеряет, сколько из этого ещё видно.

> Исследовательский прототип на локальном стенде. Публичной сети нет, настоящие разговоры ему доверять нельзя.

<a id="результаты-временной-метки"></a><a id="результаты-кооперативной-проверки-памяти-ключей"></a><a id="результаты-производительности"></a>

<p align="center"><picture>
  <source media="(prefers-color-scheme: dark) and (min-width: 768px)" srcset="docs/img/readme/facts-ru-dark.svg">
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/readme/facts-ru-dark-narrow.svg">
  <source media="(max-width: 767px)" srcset="docs/img/readme/facts-ru-light-narrow.svg">
  <img src="docs/img/readme/facts-ru-light.svg" width="100%" alt="Три карточки. Временные метки, отнесённые к верному потоку: 40 из 40 без часов узлов, 0 из 40 с ними. Процессы, где поиск в памяти ещё находил пароль: 30 из 30 без мер, 0 из 30 со всеми мерами. Медианный круг через три узла без задержек: 120.6 микросекунды">
</picture></p>

<sub>Один хост, контейнер Linux, настоящей сети нет. Круг измерен до эхо-сервиса, и его ревизия не та, что у таблицы ниже. Каждое число относится к [своей ревизии](docs/ru/RESULTS.md), ни одно не получено на текущем релизе. Первая карточка: при 75 мс цепочки закрылись, а 66.5 мс из таблицы ниже против меток не проверялись. Вторая карточка: в заблокированные буферы поиск не заглядывает, поэтому часть падения это то, чего он не видит; она только про пароль, копии ключей ячеек [в памяти находились](docs/ru/RESULTS.md#результаты-кооперативной-проверки-памяти-ключей). Таблицы: [временная метка](docs/ru/RESULTS.md#результаты-временной-метки), [пароль](docs/ru/RESULTS.md#результаты-растяжения-пароля), [круг](docs/ru/RESULTS.md#результаты-производительности). Атака первой карточки смотрит только на ячейки. Открытие и закрытие соединений тоже связывает концы цепочки, см. [LIMITATIONS](docs/ru/LIMITATIONS.md).</sub>

<a id="система"></a>

## Как это работает

Розовым отмечено то, что может использовать наблюдатель, здесь и на всех картинках.

<p align="center"><picture>
  <source media="(prefers-color-scheme: dark) and (min-width: 768px) and (prefers-reduced-motion: no-preference)" srcset="docs/img/readme/path-ru-dark.svg">
  <source media="(prefers-color-scheme: dark) and (min-width: 768px)" srcset="docs/img/readme/path-ru-dark.svg#still">
  <source media="(prefers-color-scheme: dark) and (prefers-reduced-motion: no-preference)" srcset="docs/img/readme/path-ru-dark-narrow.svg">
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/readme/path-ru-dark-narrow.svg#still">
  <source media="(max-width: 767px) and (prefers-reduced-motion: no-preference)" srcset="docs/img/readme/path-ru-light-narrow.svg">
  <source media="(max-width: 767px)" srcset="docs/img/readme/path-ru-light-narrow.svg#still">
  <source media="(prefers-reduced-motion: reduce)" srcset="docs/img/readme/path-ru-light.svg#still">
  <img src="docs/img/readme/path-ru-light.svg" width="100%" alt="Сообщение идёт от вас через три узла к контакту. Вначале на нём три слоя, каждый узел снимает один. Узел 1 видит вас и узел 2, узел 2 видит узлы 1 и 3, узел 3 держит mailbox и видит узел 2 и две связанные очереди. Текст не видит никто из них">
</picture></p>

- **Три узла, выбранных случайно.** Клиент выбирает цепочку из узлов своего списка; в разговоре последний узел задан, на нём mailbox. Каждый узел снимает один слой и видит только соседей.
- **Один размер.** У полезной и фоновой ячейки до выхода одинаковы размер и заголовок. Сообщение должно поместиться в одну ячейку, более длинное отклоняется.
- **Ключи только в памяти.** Сессионные ключи эфемерные и хранятся в заблокированных буферах, которые зануляются после использования. Копии, которые криптобиблиотеки держат на обычной куче, этим не закрыты: от swap их удерживает только блокировка всего процесса, с которой узел работает по умолчанию, а клиент по флагу ([LIMITATIONS](docs/ru/LIMITATIONS.md)). Сам узел на диск ничего не пишет, и после старта это обеспечивает ядро.
- **Mailbox, который не может прочесть.** Два клиента говорят через очереди на последнем узле, под собственным сквозным слоем. Mailbox может понять, что две очереди связаны.

<a id="результаты"></a><a id="результаты-профилей-сети"></a><a id="границы-этих-чисел"></a>

## Что показывают измерения

Наблюдатель считает кадры на входе потока в цепочку и на последнем канале между узлами, а затем ищет пары, которые движутся вместе.

<p align="center"><picture>
  <source media="(prefers-color-scheme: dark) and (min-width: 768px)" srcset="docs/img/readme/trace-ru-dark.svg">
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/readme/trace-ru-dark-narrow.svg">
  <source media="(max-width: 767px)" srcset="docs/img/readme/trace-ru-light-narrow.svg">
  <img src="docs/img/readme/trace-ru-light.svg" width="100%" alt="Кадры за 100 мс одного и того же потока в двух записанных прогонах, на входе и на выходе. Без защиты выход повторяет вход, AUC 1.000. Когда узлы шлют по своим часам, выход ровный, AUC 0.531, где 0.5 это угадывание">
</picture></p>

**Лишний трафик эту атаку не остановил. Узлы, которые шлют по своим часам, приблизили её к угадыванию. Цена: полоса примерно втрое больше или ещё выше, круг дольше.**

<p align="center"><picture>
  <source media="(prefers-color-scheme: dark) and (min-width: 768px)" srcset="docs/img/readme/price-ru-dark.svg">
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/readme/price-ru-dark-narrow.svg">
  <source media="(max-width: 767px)" srcset="docs/img/readme/price-ru-light-narrow.svg">
  <img src="docs/img/readme/price-ru-light.svg" width="100%" alt="AUC атаки против полосы между узлами, рядом с точками медианный круг. Фон поверх остаётся на 1.0, постоянная скорость клиента на 0.93-0.96, часы узлов на 0.53-0.57 при полосе в три-шесть раз больше и круге от 81 до 226 мс">
</picture></p>

| Защита | AUC | Полоса | Круг, мс |
|---|---|---|---|
| нет | 1.000 | x1.00 | 0.131 |
| фон поверх сообщений, +2x | 1.000 | x2.99 | 0.115 |
| постоянная скорость клиента, 70 мс | 0.943 | x2.85 | 48 |
| часы узлов, 66.5 мс | 0.531 | x3.00 | 178 |

Атаки здесь смотрят только на ячейки. Открытие и закрытие соединений тоже связывает концы цепочки, см. [LIMITATIONS](docs/ru/LIMITATIONS.md).

<sub>Медианы пяти прогонов по 30 с, окно 10 мс, loopback, классический канал, ревизия 8a7b140. Отметка нагрузки не измерялась (серия до правила). Эхо-топология: разговора через mailbox в этих числах нет. Описательно: одиночные прогоны с часами узлов 66.5 мс дали 0.263-0.641. Атака базовая, без сдвига по времени и без обученной модели. Точки постоянной скорости клиента взяты из одного набора, по всем трём медианы 0.922-0.988; на графике нет периода клиента 200 мс, AUC 0.987 и круг 914 мс. При [эмуляции задержек и потерь](docs/ru/RESULTS.md#результаты-профилей-сети), отдельная серия: 1.000 без защиты, 0.426-0.573 с одними часами узлов, оба окна. Таблицы и границы: [RESULTS](docs/ru/RESULTS.md#результаты).</sub>

<a id="криптография"></a>

## Два замка на каждом канале

<p align="center"><picture>
  <source media="(prefers-color-scheme: dark) and (min-width: 768px) and (prefers-reduced-motion: no-preference)" srcset="docs/img/readme/locks-ru-dark.svg">
  <source media="(prefers-color-scheme: dark) and (min-width: 768px)" srcset="docs/img/readme/locks-ru-dark.svg#still">
  <source media="(prefers-color-scheme: dark) and (prefers-reduced-motion: no-preference)" srcset="docs/img/readme/locks-ru-dark-narrow.svg">
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/readme/locks-ru-dark-narrow.svg#still">
  <source media="(max-width: 767px) and (prefers-reduced-motion: no-preference)" srcset="docs/img/readme/locks-ru-light-narrow.svg">
  <source media="(max-width: 767px)" srcset="docs/img/readme/locks-ru-light-narrow.svg#still">
  <source media="(prefers-reduced-motion: reduce)" srcset="docs/img/readme/locks-ru-light.svg#still">
  <img src="docs/img/readme/locks-ru-light.svg" width="100%" alt="Два навесных замка на одном записанном канале, X25519 и ML-KEM-1024. Если падает только один, запись остаётся закрытой, если падают оба, открывается">
</picture></p>

Соседи согласуют ключ канала сразу двумя способами, X25519 и ML-KEM-1024. Тому, кто записал канал сегодня, придётся сломать оба, чтобы открыть его позже, при допущениях [CRYPTO](docs/ru/CRYPTO.md). Речь только о записи: снимок памяти узла, сделанный вскоре после рукопожатия, может её открыть, а готового доказательства именно этих шаблонов нет.

Сквозное рукопожатие двух клиентов `-peer` гибридное так же: оно закрывает содержимое записанного разговора, а не сам его факт. Всё это только в наборе по умолчанию. Установка цепочки, подписи и набор ГОСТ пока классические, цена гибридных рукопожатий не измерена.

<a id="запуск-стенда"></a><a id="требования"></a>

## Попробовать

Нужны Docker с движком linux/amd64, kind, kubectl, make, bash, curl и Go 1.27.5.

```
git clone https://github.com/jimichi-org/jimichi && cd jimichi
make up      # кластер kind, пять узлов, два клиента
make stats   # агрегированные счётчики узлов
make down    # удалить кластер
```

Атаке кластер не нужен, отчёты она пишет в `artifacts/`:

```
# без часов узлов, около 12 минут
make sweep
# с часами узлов
bash scripts/sweep.sh -set paced -flows 10 -duration 30s -repeats 3 -bins 10ms,100ms
```

`make up` заканчивается проверками: круг через mailbox и клиент с чужим якорем доверия, который отказывается от цепочки. Блокировка памяти есть только на Linux: на другой системе узел с настройками по умолчанию не стартует. Развёртывание подробно: [ARCHITECTURE](docs/ru/ARCHITECTURE.md#развёртывание).

Узел по умолчанию не даёт выгружать в swap ни одну страницу процесса (`-keymem all,lockall`), и для этого ему нужен `RLIMIT_MEMLOCK` без ограничения: в Docker `--ulimit memlock=-1`, в systemd `LimitMEMLOCK=infinity`. Без такого предела остаётся `-keymem all`, и тогда swap лучше выключить:

- Linux: `sudo swapoff -a`, проверить `swapon --show`, вывод должен быть пустым; то же на раннере CI
- WSL2: `swap=0` в разделе `[wsl2]` файла `.wslconfig`; файл подкачки самой Windows этим не закрыт

`bash scripts/swapcheck.sh` показывает разницу на одном узле; для него swap, наоборот, нужен.

Вне контейнера узел и клиент собираются с `CGO_ENABLED=0 GOEXPERIMENT=runtimesecret`: без первого им не даст стартовать песочница (`-sandbox strict`), без второго `-keymem all`.

<a id="состояние"></a>

## Что защищает и чего не защищает

| Стремится защитить | Не защищает |
|---|---|
| текст, от узлов и от mailbox | устройство, которое уже захвачено |
| длину сообщения в пределах одной ячейки | сам факт, что вы пользуетесь jimichi |
| кто с кем говорит, от любого одного узла на пути, кроме mailbox | кто с кем говорит, от mailbox вместе с наблюдателем входных каналов |
| тайминги потока, с часами узлов, от базовой атаки выше | от любой атаки по таймингам: проверены только две, описанные выше |
| записанный канал, двумя согласованиями ключа | записанную установку цепочки, если падёт эллиптическая кривая |
| наличие второго тома в контейнере клиента, одно состояние файла, сгенерированный пароль | под принуждением: второй том это легенда, а не иммунитет |

Часы узлов включаются настройкой, чтобы их цену можно было измерить. Полный список: [LIMITATIONS](docs/ru/LIMITATIONS.md), нарушители: [THREAT_MODEL](docs/ru/THREAT_MODEL.md).

<a id="результаты-контейнера-клиента"></a><a id="кооперативные-наблюдения-узлов"></a><a id="воспроизведение"></a><a id="что-измеряется"></a><a id="раскладка"></a>

## Документация

| Читать | Чтобы узнать |
|---|---|
| [RESULTS](docs/ru/RESULTS.md) | все серии с границами: [атака](docs/ru/RESULTS.md#результаты), [профили сети](docs/ru/RESULTS.md#результаты-профилей-сети), [временная метка](docs/ru/RESULTS.md#результаты-временной-метки), [память ключей](docs/ru/RESULTS.md#результаты-кооперативной-проверки-памяти-ключей), [растяжение пароля](docs/ru/RESULTS.md#результаты-растяжения-пароля), [память клиента](docs/ru/RESULTS.md#результаты-памяти-клиента-открытый-текст-и-право-забора), [наблюдения узлов](docs/ru/RESULTS.md#кооперативные-наблюдения-узлов), [контейнер клиента](docs/ru/RESULTS.md#результаты-контейнера-клиента), [производительность](docs/ru/RESULTS.md#результаты-производительности); [как воспроизвести](docs/ru/RESULTS.md#воспроизведение) |
| [ARCHITECTURE](docs/ru/ARCHITECTURE.md) | компоненты, формат ячейки, как строится цепочка, [раскладка пакетов](docs/ru/ARCHITECTURE.md#раскладка-пакетов) |
| [PROTOCOL](docs/ru/PROTOCOL.md) | форматы на проводе байт за байтом, состояния, отказы, контрольные примеры |
| [THREAT_MODEL](docs/ru/THREAT_MODEL.md) | активы, нарушители, отрицаемость |
| [CRYPTO](docs/ru/CRYPTO.md) | два набора, c25519 по умолчанию и ГОСТ, и рукопожатия |
| [EXPERIMENT](docs/ru/EXPERIMENT.md) | атака, метрики, методика каждого блока |
| [LIMITATIONS](docs/ru/LIMITATIONS.md) | где кончаются утверждения |
| [GLOSSARY](docs/ru/GLOSSARY.md) | термины |

## Цитирование

[CITATION.cff](CITATION.cff) или DOI [10.5281/zenodo.23001699](https://doi.org/10.5281/zenodo.23001699).

## Лицензия

AGPL-3.0-or-later, см. [LICENSE](LICENSE). Копия gogost в crypto/gost/gogost под GPL-3.0-only, см.
[COPYING](crypto/gost/gogost/COPYING); двоичный файл с ней остаётся под версией 3.
