@echo off
rem Pasada de ingesta para el Programador de tareas de Windows.
rem Ejecuta graph_import.py desde la raiz del proyecto con el venv y el .env local.
rem El bloqueo storage\ingest.lock impide pasadas simultaneas: si otra sigue en curso,
rem esta termina con codigo 3 sin tocar nada.
rem Resumen JSON de la ultima pasada: storage\logs\graph-import-ultima.json
rem Avisos y errores (acumulado):     storage\logs\graph-import.log

setlocal
cd /d "%~dp0..\.."
if not exist "storage\logs" mkdir "storage\logs"
echo [%date% %time%] inicio>> "storage\logs\graph-import.log"
".venv\Scripts\python.exe" engine\graph_import.py --env-file .env --resumen storage\logs\graph-import-ultima.json >> "storage\logs\graph-import.log" 2>&1
set "RC=%ERRORLEVEL%"
echo [%date% %time%] fin codigo=%RC%>> "storage\logs\graph-import.log"
exit /b %RC%
