@echo off
setlocal
cd /d "%~dp0"
echo === Установка зависимостей дашборда аномалий ===
if not exist ".venv\Scripts\python.exe" (
    echo Создаю виртуальное окружение .venv ...
    where py >nul 2>nul
    if %errorlevel%==0 (
        py -3 -m venv .venv
    ) else (
        python -m venv .venv
    )
    if errorlevel 1 (
        echo ОШИБКА: Python не найден. Установите Python 3.10+ с python.org и повторите.
        pause
        exit /b 1
    )
)
echo Устанавливаю пакеты для дашборда из requirements-desktop.txt ...
".venv\Scripts\python.exe" -m pip install --upgrade pip
".venv\Scripts\python.exe" -m pip install -r requirements-desktop.txt
if errorlevel 1 (
    echo ОШИБКА установки зависимостей. Проверьте интернет и повторите.
    pause
    exit /b 1
)
echo.
echo Готово. Для запуска дашборда выполните: start.bat
echo Для полного цикла (обучение, отчёты) доустановите:
echo     .venv\Scripts\python.exe -m pip install -r requirements.txt
pause
