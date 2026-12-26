NAV = ["dashboard", "quick", "deep", "usb", "threats", "quarantine", "database",
       "reports", "inspector", "settings", "about"]

TEXT: dict[str, tuple[str, str]] = {
    "dashboard": ("Dashboard", "لوحة التحكم"),
    "quick": ("Quick Scan", "الفحص السريع"),
    "deep": ("Deep Scan", "الفحص العميق"),
    "usb": ("USB Protection", "حماية USB"),
    "threats": ("Threat Center", "مركز التهديدات"),
    "quarantine": ("Quarantine", "الحجر الصحي"),
    "database": ("Threat Database", "قاعدة التهديدات"),
    "reports": ("Reports", "التقارير"),
    "inspector": ("Windows Inspector", "فاحص Windows"),
    "settings": ("Settings", "الإعدادات"),
    "about": ("About", "حول البرنامج"),
    "never": ("No scan has run yet", "لم يُجرَ أي فحص بعد"),
    "last": ("Last completed scan: {}", "آخر فحص مكتمل: {}"),
    "tagline": ("Smart Protection. Complete Confidence.", "حماية ذكية. ثقة كاملة."),
    "start": ("Start Quick Scan", "بدء الفحص السريع"),
    "soon": ("Not available in this version", "غير متاح في هذا الإصدار"),
    "open": ("Open detections", "اكتشافات مفتوحة"),
    "held": ("In quarantine", "في الحجر"),
    "files": ("Files inspected today", "ملفات فُحصت اليوم"),
    "devices": ("USB devices seen", "أجهزة USB المسجلة"),
    "loading": ("Loading…", "جارٍ التحميل…"),
    "error": ("Could not load data", "تعذّر تحميل البيانات"),
    "sub": ('Endpoint & USB', 'حماية الجهاز و USB'),
    "head": ('Security Dashboard', 'لوحة الأمان'),
    "monitor": ('USB Monitor', 'مراقبة USB'),
    "off": ('Active while the app is open', 'تعمل والبرنامج مفتوح'),
    "engine": ('Engine 0.1 · No signature database', 'المحرك 0.1 · لا توجد قاعدة تواقيع'),
    "about_scan": ('USB drives are scanned while the app is open.',
                   'مراقبة USB تعمل والبرنامج مفتوح.'),
    "deep_btn": ('Run Deep Scan', 'تشغيل الفحص العميق'),
    "modules": ('Protection Modules', 'وحدات الحماية'),
    "usb_card": ('USB devices seen', 'أجهزة USB المسجلة'),
    "threats30": ('Threats detected (30d)', 'تهديدات مكتشفة (30 يومًا)'),
    "held_n": ('{} in quarantine', '{} في الحجر'),
    "devices_t": ('Connected USB Devices', 'أجهزة USB المتصلة'),
    "no_dev": ('No devices recorded yet', 'لم تُسجّل أي أجهزة بعد'),
    "weekly": ('Weekly Threat Telemetry', 'نشاط الفحص الأسبوعي'),
    "weekly_sub": ('Files scanned in the last 7 days', 'الملفات المفحوصة خلال آخر 7 أيام'),
    "events": ('Recent Security Events', 'أحدث الأحداث الأمنية'),
    "no_events": ('No events yet', 'لا توجد أحداث بعد'),
    "cancel": (
        'Cancel',
        'إلغاء',
    ),
    "choose": (
        'Choose folder and scan',
        'اختر مجلدًا للفحص',
    ),
    "readonly": (
        'Read-only scan. Nothing is deleted, moved or run.',
        'فحص للقراءة فقط. لا يُحذف أو يُنقل أو يُشغَّل أي شيء.',
    ),
    "file": (
        'File',
        'الملف',
    ),
    "verdict": (
        'Result',
        'النتيجة',
    ),
    "why": (
        'Reasons',
        'الأسباب',
    ),
    "counts": (
        'Files: {}  Skipped: {}  Flagged: {}',
        'الملفات: {}  المتخطاة: {}  المشتبه بها: {}',
    ),
    "st_running": (
        'Scanning…',
        'جارٍ الفحص…',
    ),
    "st_completed": (
        'Scan finished. Only shortcuts, scripts and autorun files are analyzed.',
        'انتهى الفحص. يُحلَّل فقط الاختصارات والسكربتات وملفات التشغيل التلقائي.',
    ),
    "st_cancelled": (
        'Scan cancelled. Results are incomplete.',
        'أُلغي الفحص. النتائج غير مكتملة.',
    ),
    "st_failed": (
        'Scan failed',
        'فشل الفحص',
    ),
    "suspicious": (
        'Suspicious',
        'مشبوه',
    ),
    "likely_malicious": (
        'Likely malicious',
        'يُرجَّح أنه ضار',
    ),
    "test_file": (
        'Antivirus test file',
        'ملف اختبار',
    ),
    "EICAR": (
        'Standard harmless test file',
        'ملف اختبار قياسي غير ضار',
    ),
    "LNK_SCRIPT_HOST": (
        'Shortcut starts a script program',
        'الاختصار يشغّل مفسّر أوامر',
    ),
    "LNK_HIDDEN_OR_DOWNLOAD_ARGS": (
        'Hidden window or download command',
        'أمر بنافذة مخفية أو تنزيل',
    ),
    "LNK_RUNS_FILE_ON_SAME_USB": (
        'Runs a file stored beside it',
        'يشغّل ملفًا مجاورًا له',
    ),
    "LNK_MIMICS_HIDDEN_SIBLING": (
        'Imitates a hidden item',
        'ينتحل اسم عنصر مخفي',
    ),
    "LNK_ICON_MASQUERADE": (
        'Uses a system icon as disguise',
        'يتنكر بأيقونة من النظام',
    ),
    "AUTORUN_EXEC_ENTRY": (
        'Autorun starts a program',
        'ملف autorun يشغّل برنامجًا',
    ),
    "SCRIPT_SELF_COPY": (
        'Script copies itself',
        'سكربت ينسخ نفسه',
    ),
    "SCRIPT_OBFUSCATED": (
        'Obfuscated script',
        'سكربت مموَّه',
    ),
    "HIDDEN_SYSTEM_SCRIPT": (
        'Hidden system script',
        'سكربت مخفي بصفة نظام',
    ),
    "st_device_removed": (
        'Device removed. Scan incomplete.',
        'أُزيل الجهاز. لم يكتمل الفحص.',
    ),
    "device_removed": (
        'Device removed',
        'أُزيل الجهاز',
    ),
    "completed": (
        'Completed',
        'مكتمل',
    ),
    "cancelled": (
        'Cancelled',
        'ملغى',
    ),
    "failed": (
        'Failed',
        'فشل',
    ),
    "interrupted": (
        'Interrupted',
        'متوقف',
    ),
    "usb_note": (
        'Connected removable drives. New drives are scanned while the app is open. This is not real-time protection.',
        'الأقراص القابلة للإزالة. تُفحص عند توصيلها والبرنامج مفتوح. هذه ليست حماية لحظية.',
    ),
    "size": (
        'Size',
        'السعة',
    ),
    "date": (
        'Date (UTC)',
        'التاريخ (UTC)',
    ),
    "no_sigs": (
        'No signature database is installed. Signed updates are not supported yet.',
        'لا توجد قاعدة تواقيع. التحديثات الموقعة غير مدعومة بعد.',
    ),
    "version": (
        'Version',
        'الإصدار',
    ),
    "report_note": (
        'Scan history. Export it as HTML or PDF.',
        'سجل الفحص. يمكنك تصديره HTML أو PDF.',
    ),
    "type": (
        'Type',
        'النوع',
    ),
    "status": (
        'Status',
        'الحالة',
    ),
    "files_n": (
        'Files',
        'الملفات',
    ),
    "skipped": (
        'Skipped',
        'المتخطاة',
    ),
    "flagged": (
        'Flagged',
        'المشتبه بها',
    ),
    "export": (
        'Export report',
        'تصدير التقرير',
    ),
    "inspect_note": (
        'Programs that start with Windows. Read-only. Being listed does not mean a program is harmful.',
        'برامج تبدأ مع Windows. للقراءة فقط. ظهور البرنامج هنا لا يعني أنه ضار.',
    ),
    "location": (
        'Location',
        'الموقع',
    ),
    "name": (
        'Name',
        'الاسم',
    ),
    "command": (
        'Command',
        'الأمر',
    ),
    "rescan": (
        'Refresh',
        'تحديث',
    ),
    "settings_note": (
        'Language is changed from the top bar.',
        'تغيير اللغة من الشريط العلوي.',
    ),
    "value": (
        'Value',
        'القيمة',
    ),
    "auto_scan": (
        'Scan USB drives automatically',
        'فحص الفلاش تلقائيًا',
    ),
    "on": (
        'On',
        'مفعّل',
    ),
    "off_": (
        'Off',
        'متوقف',
    ),
    "toggle_usb": (
        'Turn automatic USB scan on or off',
        'تشغيل أو إيقاف فحص الفلاش التلقائي',
    ),
    "about_text": (
        'Advanced Windows Security & USB Protection. Smart Protection. Complete Confidence.',
        'أمان Windows وحماية USB. حماية ذكية. ثقة كاملة.',
    ),
    "developer": (
        'Developer',
        'المطور',
    ),
}
