// Выбор нового пароля в формах смены/регистрации: 1 поле — обычный вход/регистрация,
// 2 поля — [текущий, новый], 3+ — по последним трём (текущий, новый, повтор) с проверкой
// совпадения повтора и отличия от текущего; учитывается autocomplete="new-password".

export interface PasswordInputValue {
  value: string;
  autocomplete?: string | null;
}

export interface InputVisibility {
  display: string;
  visibility: string;
  opacity: string;
  width: number;
  height: number;
}

export function isVisibleInput(style: InputVisibility): boolean {
  return (
    style.display !== "none" &&
    style.visibility !== "hidden" &&
    style.opacity !== "0" &&
    style.width > 0 &&
    style.height > 0
  );
}

function hasNewPasswordHint(input: PasswordInputValue): boolean {
  return (input.autocomplete ?? "")
    .toLowerCase()
    .split(/\s+/)
    .includes("new-password");
}

/**
 * Вернуть значение нового пароля для сохранения/обновления записи или null,
 * если форма не похожа на смену/регистрацию пароля.
 */
export function pickNewPassword(inputs: PasswordInputValue[]): string | null {
  const filled = inputs.filter((i) => i.value.length > 0);
  if (filled.length === 0) return null;
  if (filled.length === 1) return filled[0].value;

  const explicit = inputs.find((i) => hasNewPasswordHint(i) && i.value.length > 0);
  if (explicit) {
    const allSame = inputs.every((i) => i.value === explicit.value);
    if (!allSame) return explicit.value;
  }

  if (inputs.length === 2) {
    const current = inputs[0];
    const next = inputs[1];
    if (current.value !== next.value && next.value.length > 0) return next.value;
    return null;
  }

  const last = inputs.slice(-3);
  const current = last[0]?.value ?? "";
  const newPass = last[1]?.value ?? "";
  const repeat = last[2]?.value ?? "";
  if (
    (newPass === repeat && current !== newPass && current !== repeat) ||
    (current === newPass && repeat !== newPass && repeat !== current)
  ) {
    return newPass.length > 0 ? newPass : null;
  }
  return null;
}
