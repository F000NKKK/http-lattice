<div align="center">

<a id="top"></a>

# 📡 HTTP Lattice

### HTTP/1.1 и HTTP/2 с ограниченной памятью и явным I/O

[![CI](https://github.com/F000NKKK/http-lattice/actions/workflows/ci.yml/badge.svg)](https://github.com/F000NKKK/http-lattice/actions/workflows/ci.yml)
[![License: MPL 2.0](https://img.shields.io/badge/license-MPL--2.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-2024-orange.svg)](Cargo.toml)

🇺🇸 [English](README.md) | 🇷🇺 **Русский**

[Архитектура](ARCHITECTURE.md) • [Исходники](crates/) • [Разработка](#-разработка)

</div>

---

## 📖 Обзор

<div align="center">

# HTTP Lattice

### Движки HTTP/1.1 и HTTP/2 с явными ограничениями и внешним транспортом

[![CI](https://github.com/F000NKKK/http-lattice/actions/workflows/ci.yml/badge.svg)](https://github.com/F000NKKK/http-lattice/actions/workflows/ci.yml)
[![Лицензия: MPL 2.0](https://img.shields.io/badge/license-MPL--2.0-blue.svg)](LICENSE)
[![MSRV](https://img.shields.io/badge/MSRV-1.100-lightgrey.svg)](Cargo.toml)

[English](README.md) · **Русский**

[Возможности](#возможности) · [Платформы](#платформы) · [Быстрый старт](#быстрый-старт) · [Архитектура](#архитектура) · [Ограничения](#ограничения)

</div>

---

## Обзор

HTTP Lattice разделяет модель HTTP, протокольные движки и контракты
транспорта. Приложение выбирает часы, поставщика транспорта, политику TLS,
допуск соединений и маршрутизацию. Нативному профилю не нужны Hyper,
крейты `http` и `bytes`, Tokio или async-io.

## Возможности

| Профиль | Что реализовано |
| --- | --- |
| `http1` | Клиент с origin-form, ограничениями заголовков и тела, фиксированными, порционными и ограниченными закрытием соединения ответами. Необязательный эксклюзивный пул для одного адресата. Серверный читатель сохраняет порядок запросов и принимает тела с Content-Length и chunked. |
| `http2` | Один запрос на соединение, двоичные кадры, HPACK с Хаффманом, прямой HTTP/2 либо TLS-провайдер с проверкой ALPN. |
| `http2-server` | Один обмен на уже принятом соединении с общим абсолютным дедлайном. |
| `http3-wire` | Заголовки кадров HTTP/3, заимствованные данные, начальные SETTINGS, статический QPACK и разбор потока запроса/ответа. Без транспортного драйвера HTTP/3 и QUIC-соединения. |
| `http3` | Асинхронный клиент HTTP/3 на один запрос через явный провайдер QUIC. Управляющий поток партнёра должен прийти первым; QPACK без динамической таблицы. Без нативного endpoint и повторов. |
| `hpack` | Кодек HPACK без транспорта и HTTP-клиента. |
| `tls` | Интеграция с TLS Lattice. Поставщика и политику доверия задаёт приложение. |

На отправке HTTP/1.1 заголовки и тело, а в HTTP/2 заголовок DATA и срез
тела передаются Async Lattice отдельно, без склейки на этом уровне.
Провайдер может записать их вместе или по очереди. Это не гарантия
сквозного zero-copy для чтения, декодирования и шифрования.

## Платформы

Linux, Windows и macOS выбирают соответствующих поставщиков Transport
и Async. Кодеки и модель переносимы. Фичи ОС не открывают версии HTTP
сами по себе.

## Быстрый старт

[Подключение и пример создания запроса](README.md#quick-start).
Для проверки полного локального обмена выполните
`cargo test --workspace --all-features` из репозитория.

## Архитектура

`http-lattice-model` владеет данными и семантикой HTTP,
`http-lattice-platform` определяет порты ввода-вывода,
`http-lattice-http1`, `http-lattice-http2` и `http-lattice-hpack`
реализуют протоколы. Фасад собирает их, но не дублирует TLS и сокеты.

[Архитектура](ARCHITECTURE.ru.md) · [Общие правила](RULES.md) · [Вход для разработчика](AGENTS.md)

## Ограничения

Пока нет HTTP/3, пула или мультиплексированного драйвера HTTP/2,
публичного потокового API тела, апгрейдов, общего разбора URL и расширений
чанков HTTP/1.1. Пул HTTP/1.1 выдаёт соединение одному запросу за раз.
Серверный драйвер HTTP/2 не управляет TLS-слушателем.

## 🛠️ Разработка

```sh
cargo check --workspace
cargo test --workspace
```

Матрица поддерживаемых фич описана в архитектуре и CI репозитория.
