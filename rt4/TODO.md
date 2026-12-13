# План доработки (служебный файл, не часть проекта)

## Python (rt2)
- [ ] export_onnx.py: экспорт model.pt -> model.onnx + meta, верификация; интеграция в run_all.py
- [ ] desktop_app.py: POST /api/load (загрузка CSV), POST /api/threshold, GET /api/export, top_features через ONNX, labeled-флаг, LSTM input
- [ ] web/app.py: те же API на torch
- [ ] index.html: ФИКС графика оценки (рисует p.v вместо p.s), панель загрузки/порога/экспорта, KPI событий, режим без разметки
- [ ] Тесты: test_export_onnx.py, test_desktop_api.py
- [ ] README: rt3->rt, новые возможности, секция PCGuard, ссылка на PyCharm-руководство
- [ ] PyInstaller: desktop.spec, build_exe.bat, requirements-build.txt
- [ ] Прогон: pytest, run_all.py, smoke API обоих дашбордов

## PCGuard (exe)
- [ ] Фиксы: proc_count=0 в сэмплах, tcp_count через тик, кисть статус-точки, кнопки перекрывают статус в шапке, single-instance restore
- [ ] Трей: иконка, сворачивание при закрытии, меню, балloon-уведомления о критических событиях
- [ ] Телеметрия: поминутный рекордер в формате rt2 (CPU, RAM, latency p95 проверок, TCP-соединения/с, ошибки проверок, очередь TCP, IO процессов, паузы планировщика, очередь процессора PDH, сеть), файл %APPDATA%\PCGuard\telemetry.csv, загрузка истории, экспорт
- [ ] Настройки порогов тревог (CPU/RAM/z) с сохранением в ini
- [ ] rc/manifest 1.1, build.bat, README.md
- [ ] Сборка mingw, проверка

## Финал
- [ ] docs/Запуск_в_PyCharm.md
- [ ] Обновить руководства (новые API, PCGuard)
- [ ] git commit, zip, present файлов
