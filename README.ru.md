# Vixar ID Go SDK

Клиент OpenID Connect для подключения Go-приложений к Vixar ID. Библиотека не зависит от веб-фреймворка и закрытых пакетов Vixar.

## Начать работу

- [Настроить клиент и вход](docs/ru/integration.md)
- [Обработать возврат, токены и ошибки](docs/ru/integration.md#обработайте-возврат)
- [Как устроен SDK](docs/ru/architecture.md)
- [Создать приложение в Vixar ID](https://id.vixar.cc/docs)

## Требования

Go 1.25 или новее и зарегистрированный публичный либо серверный OAuth-клиент. Версия 1.0.0 готовится к выпуску; сейчас опубликована предварительная версия. Её номер и ограничения описаны в [инструкции](docs/ru/integration.md).

## Проверки при разработке

Инициализируйте публичный submodule Platform и запустите общие проверки из корня репозитория:

```sh
git submodule update --init --recursive
make go/lint go/test go/test/race go/test/cover go/vuln
```

Цель lint по умолчанию использует Go 1.26.11, совместимый с общим линтером. При необходимости задайте `GOTOOLCHAIN` явно.

Лицензия: [Apache-2.0](LICENSE).
