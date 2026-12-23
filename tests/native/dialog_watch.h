/* A dialog that waits for an answer nobody gives: the box in which an
   installer started silently says why it stops. A bench asks once a second
   (waiting_dialog), and ends its run instead of waiting for hours.
   Tested by the scenario `stuck-dialog` (tests/native/boxwtch1.c). */

/* The dialog followed (0: none), since when (GetTickCount). */
struct dialog_watch { HWND dialog; DWORD since; };

static BOOL is_dialog(HWND window)
{
    static const WCHAR dialog[7] = L"#32770";
    WCHAR class_name[16];
    if (GetClassNameW(window, class_name, 16) != 6) return FALSE;
    for (int i = 0; i < 6; ++i)
        if (class_name[i] != dialog[i]) return FALSE;
    return TRUE;
}

struct dialog_search { BOOL (*ours)(DWORD pid); HWND followed, found; };
static BOOL CALLBACK find_dialog(HWND window, LPARAM argument)
{
    struct dialog_search *search = (struct dialog_search *)argument;
    DWORD pid = 0;
    GetWindowThreadProcessId(window, &pid);
    if (!IsWindowVisible(window) || !is_dialog(window) || !search->ours(pid)) return TRUE;
    if (!search->found || window == search->followed) search->found = window;
    return search->found != search->followed;
}

/* The visible dialog of a process that `ours` accepts, once the same one
   has been up for `milliseconds`; else 0. Each call looks again: a dialog
   that closes, or gives way to another, starts the time over. */
static HWND waiting_dialog(struct dialog_watch *watch, BOOL (*ours)(DWORD pid), DWORD milliseconds)
{
    struct dialog_search search = {ours, watch->dialog, 0};
    EnumWindows(find_dialog, (LPARAM)&search);
    if (search.found != watch->dialog) {
        watch->dialog = search.found;
        watch->since = GetTickCount();
    }
    return watch->dialog && GetTickCount() - watch->since >= milliseconds ? watch->dialog : 0;
}
