VaultCore — офлайн-OCR модели PP-OCRv4 (Android)

Сюда вшиваются компактные квантованные модели распознавания (assets/ocr/, ~12–15 МБ),
которые работают 100% офлайн через ONNX Runtime Mobile (0 зависимостей от Google Play Services):

  rec_cyrillic.onnx        — reconocimiento строк (русский/кириллица), вход [1,3,48,320], выход [1,T,C]
  rec_latin.onnx           — распознавание строк (латиница), вход [1,3,48,320], выход [1,T,C]
  ppocr_keys_cyrillic.txt  — словарь CTC для кириллицы (по одному символу на строку)
  ppocr_keys_latin.txt     — словарь CTC для латиницы
  (опционально) det.onnx   — детектор текстовых областей (DB), используется пайплайном предобработки

Без этих файлов приложение собирается и работает (QR/штрихкоды через zxing-core, ручной ввод текста OCR),
а при попытке распознать изображение показывает понятную ошибку OcrUnavailableException.

Как получить модели (Python НЕ используется — только PowerShell + скачивание готовых ONNX):

  powershell -ExecutionPolicy Bypass -File .\scripts\fetch-ocr-models.ps1

Скрипт скачивает открытые ONNX-модели семейства PP-OCRv4 (RapidOCR / PaddleOCR, Apache-2.0)
в эту папку и проверяет SHA-256. После этого пересоберите APK:
  cd android-app && ./gradlew assembleRelease
