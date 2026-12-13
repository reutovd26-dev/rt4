@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" call install.bat
if not exist ".venv\Scripts\python.exe" (
    echo Не найдено виртуальное окружение. Сначала выполните install.bat
    pause
    exit /b 1
)
".venv\Scripts\python.exe" -c "import flask, pandas, numpy, onnxruntime" >nul 2>nul
if errorlevel 1 (
    echo Доустанавливаю зависимости дашборда...
    ".venv\Scripts\python.exe" -m pip install -r requirements-desktop.txt
)
echo Запуск дашборда. В браузере откроется http://127.0.0.1:5000
echo Для остановки закройте это окно.
".venv\Scripts\python.exe" desktop_app.py %*
if errorlevel 1 (
    echo.
    echo Дашборд завершился с ошибкой. Журнал: %LOCALAPPDATA%\AnomalyDetector\app.log
)
pause
