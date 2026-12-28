VaultCore — офлайн-OCR модели PP-OCRv4 (Android)

В assets/ocr/ вшиты компактные ONNX-модели детекции и распознавания строк (~22 МБ),
которые работают 100% офлайн через ONNX Runtime Mobile (0 зависимостей от Google Play Services):

  Файл                      Назначение                                         Вход / выход ONNX
  ------------------------  -------------------------------------------------  ------------------------------
  det_ppocrv4.onnx          DBNet-детектор текстовых строк (mobile)            x [1,3,H,W] (H,W кратны 32)
                                                                               -> sigmoid_0.tmp_0 [1,1,H,W]
  rec_cyrillic.onnx         Распознавание строк: русский/кириллица              x [1,3,48,W] (W динамическая)
                                                                               -> softmax_2.tmp_0 [1,T,165]
  rec_latin.onnx            Распознавание строк: латиница                       x [1,3,48,W] (W динамическая)
                                                                               -> softmax_2.tmp_0 [1,T,187]
  ppocr_keys_cyrillic.txt   CTC-словарь кириллицы: 163 строки, первая — пробел  (blank + 163 + пробел = 165)
  ppocr_keys_latin.txt      CTC-словарь латиницы: 185 строк, первая — пробел    (blank + 185 + пробел = 187)

Пайплайн (OcrEngine + OcrPostprocess): zxing-core QR/штрихкод -> DBNet-детекция строк (resize min 736,
кратность 32, порог 0.3, box_thresh 0.5, unclip 1.6) -> вырезка кропов -> rec_cyrillic + rec_latin ->
CTC greedy decode -> выбор лучшего результата -> сортировка в порядке чтения.

Без этих файлов приложение собирается и работает (QR/штрихкоды через zxing-core, ручной ввод текста OCR),
а при попытке распознать изображение показывает понятную ошибку OcrUnavailableException.

Источники и лицензии (Apache-2.0):
  det_ppocrv4.onnx        <- RapidAI/RapidOCR (ModelScope), onnx/PP-OCRv4/det/ch_PP-OCRv4_det_mobile.onnx
  rec_cyrillic.onnx       <- RapidAI/RapidOCR (ModelScope), onnx/PP-OCRv4/rec/cyrillic_PP-OCRv3_rec_mobile.onnx
  rec_latin.onnx          <- RapidAI/RapidOCR (ModelScope), onnx/PP-OCRv4/rec/latin_PP-OCRv3_rec_mobile.onnx
  ppocr_keys_cyrillic.txt <- PaddlePaddle/PaddleOCR, ppocr/utils/dict/cyrillic_dict.txt
  ppocr_keys_latin.txt    <- PaddlePaddle/PaddleOCR, ppocr/utils/dict/latin_dict.txt
  (В каталоге ModelScope PP-OCRv4 rec-модели кириллицы/латиницы исторически носят имя *_PP-OCRv3_rec_mobile.onnx;
   хэши файлов совпадают с закреплёнными ниже.)

Проверенные SHA-256 (нижний регистр):
  d2a7720d45a54257208b1e13e36a8479894cb74155a5efe29462512d42f49da9  det_ppocrv4.onnx
  1efb65bdc460af1c0e8733d005b20952b17ca5aac10ddb56c968333791c5eaa3  rec_cyrillic.onnx
  e9d7a33667e8aaa702862975186adf2012e3f390cc0f9422865957125f8071cf  rec_latin.onnx
  369a82c6c8c479784a5d726448b83b1eafb5fef0a4129a5eaa3929625ddcd132  ppocr_keys_cyrillic.txt
  8e6d4e3629788c35c31f7e530287d6147b549bb7a265bd6708bb281134429e2c  ppocr_keys_latin.txt

Как получить/проверить модели (Python НЕ используется — только PowerShell + готовые ONNX):
  powershell -ExecutionPolicy Bypass -File .\scripts\fetch-ocr-models.ps1
Скрипт скачивает файлы из указанных источников, проверяет SHA-256 и пропускает уже совпадающие.
После этого пересоберите APK:
  cd android-app && ./gradlew assembleRelease
