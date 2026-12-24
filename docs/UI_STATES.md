# Missing UI states
All use existing tokens and components (SgCard, SgButton, SgBadge, SgTable, SgConfirmDialog). No layout changes. Arabic text is a draft for your review; layouts mirror, while paths and hashes stay left to right.

| State | Placement and behaviour | English | العربية | Actions |
|---|---|---|---|---|
| First run | Dialog over Dashboard: language, USB setting, limits notice | Welcome to SELWY GUARD | مرحبًا بك في SELWY GUARD | Start quick scan / Later |
| Empty | Centered in the table or card | No scans yet | لم يُجرَ أي فحص بعد | Quick scan |
| Loading | Skeleton rows after 300 ms; indeterminate bar if total unknown | Loading… | جارٍ التحميل… | none |
| Error | Inline card, error color, error code | Something went wrong | حدث خطأ | Retry / Open log |
| Cancelled | Scan result header, amber badge | Scan cancelled. Results are incomplete | أُلغي الفحص. النتائج غير مكتملة | Scan again |
| USB removed | Scan screen banner | Device removed. Scan incomplete | أُزيل الجهاز. لم يكتمل الفحص | View partial results |
| Quarantine failure | Dialog stating the file was not moved | Could not quarantine. The file is still in its original place | تعذّر الحجر. ما زال الملف في مكانه الأصلي | Retry / Close |
| Restore conflict | SgConfirmDialog with both files' size and date | A file with this name already exists | يوجد ملف بهذا الاسم | Keep both / Replace / Cancel |
| Recovery preview | Table with checkboxes, path, attributes | Review hidden items before restoring | راجع العناصر المخفية قبل استعادتها | Restore selected / Cancel |
| Windows Inspector | Table: location, name, command, readable; read-only | Read-only inspection | فحص للقراءة فقط | Run / Export |
| Update failure | Threat Database card, current version unchanged | Update rejected. Your database was not changed | رُفض التحديث. لم تتغير قاعدة البيانات | View reason / Choose file |

Accessibility: state is never shown by color alone, dialogs default to the safe button, all actions are keyboard reachable.

Rule attribution: the Threat Center detail panel gains one line, "Rule by <author>".
