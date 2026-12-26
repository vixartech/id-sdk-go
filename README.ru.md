# Vixar ID Go SDK

Клиент OpenID Connect для подключения Go-приложений к Vixar ID. Библиотека не зависит от веб-фреймворка и закрытых пакетов Vixar.

## Начать работу

- [Настроить клиент и вход](docs/ru/integration.md)
- [Обработать возврат, токены и ошибки](docs/ru/integration.md#обработайте-возврат)
- [Как устроен SDK](docs/ru/architecture.md)
- [Создать приложение в Vixar ID](https://cc.vixar.cc/1A6o9)

## Требования

Go 1.25 или новее и зарегистрированный публичный либо серверный OAuth-клиент. Требования и примеры для версии 1.0.0 приведены в [инструкции](docs/ru/integration.md).

## Проверки при разработке

Для проверок нужны Go и Make. Команды сами установят golangci-lint и govulncheck в `.bin`.

Команда `make go/format` форматирует код и сортирует импорты. Проверки оставляют файлы без изменений.

```sh
make check
make go/test/cover
make go/vuln
```

Лицензия: [Apache-2.0](LICENSE).
