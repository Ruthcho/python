#!/usr/bin/env python3
"""vault_guard.py - כלי מקומי להגנה על קובץ סודות: נעילה, פענוח מאומת, וזיהוי שינוי."""

import os                       # פעולות מערכת הקבצים: נתיבים, דריסה, מחיקה, fsync
import sys                      # קריאה של ארגומנטים ויציאה עם קוד סטטוס
import struct                   # אריזת/פריקת מספרים בינאריים ל-PDF של הכותרת
import getpass                  # קריאת סיסמה מהמסוף בלי להציג אותה על המסך
import hashlib                  # גזירת מפתח מהסיסמה באמצעות scrypt (עם salt)
import secrets                  # יצירת ערכים אקראיים בטוחים (salt ו-nonce)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # הצפנה מאומתת AES-GCM

MAGIC = b"VGv1"                 # חתימת קובץ מזהה: "Vault Guard"
VERSION = 2                     # מספר גרסת הפורמט: 2 = כולל שם הקובץ המקורי
LOCKED_MAGIC = b"VGLK"          # חתימת קובץ שנחסם לאחר ניסיון פענוח כושל
SALT_LEN = 16                   # אורך ה-salt בבייטים (רפ"ק מומלץ)
NONCE_LEN = 12                  # אורך ה-nonce בבייטים (הגודל המומלץ ל-GCM)
TAG_LEN = 16                    # אורך תג האימות של GCM בבייטים
KEY_LEN = 32                    # אורך המפתח הנגזר: 32 בייטים = AES-256
SCRYPT_N = 2 ** 15              # עלות חישובית/זיכרון של scrypt (32 MiB)
SCRYPT_R = 8                    # גודל בלוק של scrypt
SCRYPT_P = 1                    # מידת המקביליות של scrypt
HEADER_LEN = len(MAGIC) + 1 + SALT_LEN + NONCE_LEN + 4 * 4  # אורך הכותרת הקבועה (בלי שם הקובץ)


def derive_key(passphrase: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    """גוזר ממפתח 32 בייטים מהסיסמה ומהמלח — איטי בכוונה כדי לרסן ניחושים."""
    return hashlib.scrypt(                  # פונקציית גזירת מפתח עמידה לזיכרון
        passphrase.encode("utf-8"),         # הסיסמה כקידוד UTF-8 (תומך גם בעברית)
        salt=salt,                          # המלח האקראי שנשמר בקובץ
        n=n,                                # עלות החישוב (החזקה של 2)
        r=r,                                # גודל הבלוק הפנימי של scrypt
        p=p,                                # מספר החזרות המקבילות
        dklen=KEY_LEN,                      # אורך המפתח המתקבל בבייטים
        maxmem=256 * 1024 * 1024,           # מגבלת זיכרון פנימית של scrypt (256 MiB)
    )                                       # מחזיר מפתח גיבוב 32 בייטים


def secure_delete(path: str) -> None:
    """דורס את תוכן הקובץ בנתונים אקראיים, מסנכרן לדיסק ואז מוחק אותו."""
    try:                                    # כל התיקונים כאן הם "best effort"
        size = os.path.getsize(path)        # גודל הקובץ שיש לדרוס
        with open(path, "r+b") as f:        # פתיחה לכתיבה בלי לחתוך את התוכן
            f.write(os.urandom(size))       # כתיבת נתונים אקראיים באותו אורך
            f.flush()                       # ריקון מאגר הנתונים למערכת ההפעלה
            os.fsync(f.fileno())            # כפיית כתיבה בפועל לדיסק
    except OSError:                         # אם הדריסה נכשלה (הרשאות, נעילה)
        pass                                # ממשיכים למחיקה בכל זאת
    os.remove(path)                         # מחיקת הקובץ מהספרייה
    print(f"[+] הקובץ הגלוי נמחק: {path}")  # דיווח על מחיקת הקובץ המקורי


def lock_failed_vault(vault_path: str, size: int) -> None:
    """הופך את הקובץ לקובץ חסום: מוחק את ההצפנה וכותב חתימת נעילה בלבד."""
    try:                                    # כל הפעולות כאן עלולות להיכשל
        with open(vault_path, "r+b") as f:  # פתיחה לכתיבה על הקובץ הקיים
            f.seek(0)                       # חזרה לתחילת הקובץ
            f.write(LOCKED_MAGIC)           # החלפת החתימה בחתימת קובץ חסום
            remaining = size - len(LOCKED_MAGIC)  # כמה בייטים נותרו למחיקה
            if remaining > 0:               # מחיקה בפועל של תוכן ההצפנה
                f.write(b"\x00" * remaining)  # כתיבת אפסים במקום הצופן
            f.flush()                       # ריקון המאגר למערכת ההפעלה
            os.fsync(f.fileno())            # כפיית הכתיבה לדיסק
    except OSError:                         # אם החסימה נכשלה (הרשאות, קבצים)
        pass                                # הודעה למשתמש כבר הוצגה

def seal(src_path: str) -> int:
    """מצפין קובץ סודות לקובץ .vault ומנקה את המקור הגלוי."""
    if not os.path.isfile(src_path):        # בדיקה שהקובץ המקורי קיים
        print(f"[!] לא נמצא קובץ: {src_path}")  # הודעת שגיאה למשתמש
        return 1                            # יציאה עם קוד שגיאת קלט
    with open(src_path, "rb") as f:         # פתיחת הקובץ לקריאה בינארית
        plaintext = f.read()                # קריאת כל התוכן לזיכרון
    if not plaintext:                       # מניעת הצפנת קובץ ריק בטעות
        print("[!] הקובץ ריק — פעולה בוטלה.")  # הודעה ברורה
        return 1                            # יציאה עם קוד שגיאת קלט

    passphrase = getpass.getpass("סיסמת מאסטר חדשה: ")  # קריאת סיסמה מוסתרת
    confirm = getpass.getpass("אימות סיסמה: ")           # אימות כדי למנוע הקלדה שגויה
    if passphrase != confirm:                            # השוואה בין שני הערכים
        print("[!] הסיסמאות אינן זהות — פעולה בוטלה.")   # הודעת שגיאה
        return 1                                        # יציאה עם קוד שגיאת קלט
    if len(passphrase) < 8:                             # דרישת סיסמה מינימלית
        print("[!] הסיסמה קצרה מדי (לפחות 8 תווים).")    # הודעת שגיאה
        return 1                                        # יציאה עם קוד שגיאת קלט

    salt = secrets.token_bytes(SALT_LEN)    # מלח אקראי חדש לקובץ הזה
    nonce = secrets.token_bytes(NONCE_LEN)  # nonce אקראי חדש ובטוח לכל הצפנה
    name_bytes = os.path.basename(src_path).encode("utf-8")  # שם הקובץ המקורי לשחזור
    if len(name_bytes) > 0xFFFF:            # הגנת קצה: שם ארוך מדי לשדה 2 בייטים
        print("[!] שם הקובץ ארוך מדי — פעולה בוטלה.")  # הודעת שגיאה
        return 1                            # יציאה עם קוד שגיאת קלט
    key = derive_key(passphrase, salt, SCRYPT_N, SCRYPT_R, SCRYPT_P)  # גזירת מפתח
    aead = AESGCM(key)                      # אובייקט הצפנה מאומתת עם המפתח הנגזר
    blob = aead.encrypt(nonce, plaintext, name_bytes)  # הצפנה; השם נכנס כ-AAD מוגן
    aead = None                             # ניסיון לשחרר את אובייקט ההצפנה מהזיכרון
    key = None                              # ניסיון להשכיח את המפתח מהזיכרון

    vault_path = os.path.splitext(src_path)[0] + ".vault"  # שם היעד: אותו שם עם .vault
    tmp_path = vault_path + ".tmp"          # קובץ זמני כדי שלא להשאיר חלקי קובץ
    try:                                    # טיפול בשגיאות כתיבה
        with open(tmp_path, "wb") as out:   # יצירת הקובץ הזמני לכתיבה בינארית
            out.write(MAGIC)                # כתיבת חתימת הקובץ
            out.write(struct.pack(">B", VERSION))  # כתיבת גרסת פורמט (בייט יחיד)
            out.write(salt)                 # שמירת ה-salt לקובץ
            out.write(nonce)                # שמירת ה-nonce לקובץ
            out.write(struct.pack(">III", SCRYPT_N, SCRYPT_R, SCRYPT_P))  # פרמטרי scrypt
            out.write(struct.pack(">H", len(name_bytes)))  # אורך שם הקובץ (2 בייטים)
            out.write(name_bytes)           # שם הקובץ המקורי (UTF-8)
            out.write(blob)                 # כתיבת ciphertext+tag
            out.flush()                     # ריקון המאגר
            os.fsync(out.fileno())          # כפיית הכתיבה לדיסק
        os.replace(tmp_path, vault_path)    # החלפה אטומית של היעד
    except OSError as e:                    # כשל כתיבה (הרשאות, מקום בדיסק)
        print(f"[!] שגיאה בכתיבת הקובץ המוצפן: {e}")  # הודעת שגיאה
        if os.path.exists(tmp_path):        # ניקוי קובץ זמני שנשאר
            os.remove(tmp_path)             # הסרת הקובץ הזמני
        return 1                            # יציאה עם קוד שגיאת קלט

    secure_delete(src_path)                 # מחיקת המקור הגלוי באופן מאובטח
    print(f"[+] נשמר קובץ מוצפן: {vault_path}")  # דיווח על הצלחה
    return 0                                # יציאה תקינה


def unlock(vault_path: str) -> int:
    """מפענח קובץ .vault, משחזר אותו כקובץ טקסט ומדפיס את התוכן למסך."""
    if not os.path.isfile(vault_path):      # בדיקה שהקובץ המוצפן קיים
        print(f"[!] לא נמצא קובץ מוצפן: {vault_path}")  # הודעת שגיאה
        return 1                            # יציאה עם קוד שגיאת קלט
    size = os.path.getsize(vault_path)      # גודל הקובץ לפני הקריאה (לחסימה)
    with open(vault_path, "rb") as f:       # פתיחת הקובץ לקריאה בינארית
        data = f.read()                     # קריאת כל הקובץ לזיכרון
    if data[:len(LOCKED_MAGIC)] == LOCKED_MAGIC:  # בדיקה אם הקובץ כבר חסום
        print("[!] הקובץ נחסם לאחר ניסיון פענוח כושל ולא ניתן לשחזר אותו.")  # הודעה
        return 2                            # יציאה עם קוד "הפענוח נכשל"
    if len(data) < HEADER_LEN + TAG_LEN or data[:len(MAGIC)] != MAGIC:  # מבנה/חתימה
        lock_failed_vault(vault_path, size)  # מחיקת הצופן: הקובץ נחסם
        print("[!] סיסמה שגויה או קובץ ששונה — הפענוח נדחה והקובץ נחסם.")  # הודעה אחידה
        return 2                            # יציאה עם קוד "הפענוח נכשל"

    pos = len(MAGIC)                        # מיקום סמן הקריאה בכותרת
    version = data[pos]                     # קריאת גרסת הפורמט
    pos += 1                                # קידום הסמן בייט אחד
    salt = data[pos:pos + SALT_LEN]         # חילוץ ה-salt
    pos += SALT_LEN                         # קידום הסמן
    nonce = data[pos:pos + NONCE_LEN]       # חילוץ ה-nonce
    pos += NONCE_LEN                        # קידום הסמן
    n, r, p = struct.unpack(">III", data[pos:pos + 12])  # חילוץ פרמטרי scrypt
    pos += 12                               # קידום הסמן מעל פרמטרי scrypt
    name_bytes = b""                        # שם הקובץ; ריק בגרסה 1
    if version >= 2:                        # שם הקובץ קיים רק מגרסת פורמט 2
        name_len = struct.unpack(">H", data[pos:pos + 2])[0]  # אורך השם
        pos += 2                            # קידום הסמן מעל אורך השם
        name_bytes = data[pos:pos + name_len]  # חילוץ שם הקובץ המקורי
        pos += name_len                     # קידום הסמן מעל השם
    blob = data[pos:]                       # שאר הקובץ: ciphertext+tag
    if version not in (1, VERSION) or pos + TAG_LEN > len(data):  # גרסה/מבנה פגומים
        lock_failed_vault(vault_path, size)  # מחיקת הצופן: הקובץ נחסם
        print("[!] סיסמה שגויה או קובץ ששונה — הפענוח נדחה והקובץ נחסם.")  # הודעה אחידה
        return 2                            # יציאה עם קוד "הפענוח נכשל"

    passphrase = getpass.getpass("סיסמת מאסטר: ")  # קריאת הסיסמה מוסתרת
    try:                                            # עטיפה: כל כשל בגזירה/פענוח
        key = derive_key(passphrase, salt, n, r, p)  # גזירת מפתח עם אותם פרמטרים
        aead = AESGCM(key)                              # אובייקט הצפנה עם המפתח
        aad = name_bytes if version >= 2 else None      # השם היה מוגן כנתון נלווה (AAD)
        plaintext = aead.decrypt(nonce, blob, aad)  # פענוח; נכשל אם tag לא תואם
    except Exception:                               # InvalidTag, n לא חוקי, כל כשל אחר
        lock_failed_vault(vault_path, size)          # ניסיון יחיד: הקובץ נחסם
        print("[!] סיסמה שגויה או קובץ ששונה — הפענוח נדחה והקובץ נחסם.")  # הודעה אחידה
        return 2                                    # יציאה עם קוד "הפענוח נכשל"

    if version >= 2:                                # שחזור לקובץ רק כשיש שם שמור
        name = name_bytes.decode("utf-8", errors="ignore")  # המרת השם לטקסט
        if not name or os.path.basename(name) != name:  # הגנת נתיב: מניעת יציאה מהספרייה
            lock_failed_vault(vault_path, size)      # שם פגום = הקובץ נחסם
            print("[!] סיסמה שגויה או קובץ ששונה — הפענוח נדחה והקובץ נחסם.")  # הודעה אחידה
            return 2                                # יציאה עם קוד "הפענוח נכשל"
        out_dir = os.path.dirname(os.path.abspath(vault_path))  # הספרייה של קובץ ה-vault
        out_path = os.path.join(out_dir, name)      # נתיב השחזור: לצד קובץ ה-vault
        if os.path.exists(out_path):                # הגנה: לא דורסים קובץ קיים
            print(f"[!] הקובץ כבר קיים, לא נדרס: {out_path}")  # הודעת שגיאה
            return 4                                # יציאה עם קוד "קובץ קיים"
        try:                                        # כתיבת הקובץ המשוחזר
            with open(out_path, "wb") as out:       # יצירת קובץ הטקסט
                out.write(plaintext)                # כתיבת התוכן המקורי
                out.flush()                         # ריקון המאגר
                os.fsync(out.fileno())              # כפיית הכתיבה לדיסק
        except OSError as e:                        # כשל כתיבה
            print(f"[!] שגיאה בשחזור הקובץ: {e}")    # הודעת שגיאה
            return 1                                # יציאה עם קוד שגיאת קלט
        print(f"[+] הקובץ שוחזר: {out_path}")        # דיווח על שחזור מוצלח

    sys.stdout.write(plaintext.decode("utf-8", errors="replace"))  # הדפסת התוכן
    sys.stdout.write("\n")                      # ירידת שורה בסיום ההדפסה
    return 0                                    # יציאה תקינה


def main() -> int:
    """מנתב את הפעולה (seal או unlock) לפי הארגומנטים."""
    if len(sys.argv) != 3:                      # דרישה לשלושה טוקנים בשורת הפקודה
        print("שימוש:")                          # הודעת עזרה
        print("  python vault_guard.py seal   <prod_secrets.txt>")  # שורת עזרה לנעילה
        print("  python vault_guard.py unlock <prod_secrets.vault>")  # שורת עזרה לפתיחה
        return 1                                # יציאה עם קוד שגיאת קלט
    cmd = sys.argv[1].lower()                   # חילוף פרמטר הפעולה
    target = sys.argv[2]                        # חילוף פרמטר הנתיב
    if cmd == "seal":                           # נעילה והצפנה
        return seal(target)                     # העברה לפונקציית ההצפנה
    if cmd == "unlock":                         # פענוח מאומת
        return unlock(target)                   # העברה לפונקציית הפענוח
    print(f"[!] פעולה לא מוכרת: {cmd}")          # הודעת שגיאה
    return 1                                    # יציאה עם קוד שגיאת קלט


if __name__ == "__main__":                      # הרצה ישירה של הסקריפט
    sys.exit(main())                            # סיום עם קוד החזרה מהפונקציה
