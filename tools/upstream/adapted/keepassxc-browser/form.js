// Локальная выжимка: определение нового пароля в формах смены/регистрации.
// Применяется скриптом tools/upstream/sync_upstream.py --check/--apply-patches к эталонному form.js.
function getNewPassword(passwordInputs = []) {

    if (passwordInputs.length < 2) {
        logDebug('Error: Not enough input fields to detect possible new password.');
        return '';
    }

    // Just two password fields, current and new
    if (passwordInputs.length === 2 && passwordInputs[0] !== passwordInputs[1]) {
        return passwordInputs[1].value;
    }

    // Choose the last three password fields. The first ones are almost always for something else
    const current = passwordInputs[passwordInputs.length - 3]?.value;
    const newPass = passwordInputs[passwordInputs.length - 2]?.value;
    const repeatNew = passwordInputs[passwordInputs.length - 1]?.value;

    if ((newPass === repeatNew && current !== newPass && current !== repeatNew)
        || (current === newPass && repeatNew !== newPass && repeatNew !== current)) {
        return newPass;
    }

    logDebug('Error: No valid new password found.');
    return '';
};
module.exports = { getNewPassword };
