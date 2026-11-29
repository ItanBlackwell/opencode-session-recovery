// Copyright (c) 2026 ItanBlackwell
// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, see https://mozilla.org/MPL/2.0/.
const ID = 'opencode-session-recovery';
const FAILURE_EVENTS = new Set(['session.error', 'session.execution.failed', 'session.step.failed']);
// Examine only structured error fields, never chat messages, tool output or request bodies.
function errorFields(error, depth = 0, seen = new Set()) {
  if (typeof error === 'string') return [error.slice(0, 8192)];
  if (typeof error === 'number') return [String(error)];
  if (!error || typeof error !== 'object' || depth > 5 || seen.has(error)) return [];
  seen.add(error);
  return ['code','type','name','message','status','statusCode','error','data','cause','reason','responseBody'].flatMap(key => {
    try { return errorFields(error[key], depth + 1, seen); } catch { return []; }
  });
}
function classify(error) {
  const value = errorFields(error).join(' ').toLowerCase();
  if (/\bcyber_policy\b|possible cybersecurity risk|\b(?:content_policy_violation|safety_violation|policy_violation|content_filter|moderation_blocked)\b/.test(value)) return 'policy';
  if (/\b(?:401|403|unauthorized|forbidden|invalid_api_key|insufficient_quota|quota_exceeded|billing_hard_limit)\b/.test(value)) return 'account';
  if (/\b(?:429|rate_limit_exceeded|rate limit|too many requests)\b/.test(value)) return 'rate-limit';
  if (/\b(?:500|502|503|504|econnreset|etimedout|eai_again|socket hang up|network error|connection reset|service unavailable|gateway timeout|overloaded)\b/.test(value)) return 'transient';
  return 'unknown';
}
function parseFailure(event) {
  if (!FAILURE_EVENTS.has(event?.type)) return null;
  const data = event.data ?? event.properties ?? {};
  const sessionID = data.sessionID ?? data.sessionId ?? data.info?.sessionID;
  if (typeof sessionID !== 'string' || !sessionID || sessionID.length > 256) return null;
  const error = data.error ?? data.failure ?? data.reason ?? data.info?.error;
  return { sessionID, kind: classify(error), issue: issueOf(error), event: event.type };
}
function deduper(windowMs = 15000, max = 512) {
  const cache = new Map();
  return (key, now = Date.now()) => {
    const last = cache.get(key);
    if (last !== undefined && now - last < windowMs) return false;
    cache.delete(key); cache.set(key, now);
    if (cache.size > max) cache.delete(cache.keys().next().value);
    return true;
  };
}
const issueKeys = ['cyber','policy','network','server','rate','auth','quota','unknown'];
const choices = Object.freeze(Object.fromEntries(issueKeys.map(key=>[key,Object.freeze(['none','review'])])));
function issueOf(error) {
  const kind = classify(error), value = errorFields(error).join(' ').toLowerCase();
  if(kind==='policy') return /\bcyber_policy\b|possible cybersecurity risk/.test(value)?'cyber':'policy';
  if(kind==='account') return /\b(?:insufficient_quota|quota_exceeded|billing_hard_limit)\b/.test(value)?'quota':'auth';
  if(kind==='rate-limit') return 'rate';
  if(kind==='transient') return /\b(?:econnreset|etimedout|eai_again|socket hang up|network error|connection reset)\b/.test(value)?'network':'server';
  return 'unknown';
}
function defaults() { return { actions:Object.fromEntries(issueKeys.map(k=>[k,'none'])) }; }
function normalizeSettings(value) {
  if(!value || typeof value!=='object' || !value.actions || typeof value.actions!=='object') throw new Error('Invalid settings');
  const result=defaults();
  for(const key of issueKeys) {
    const action=value.actions[key];
    if(!choices[key].includes(action)) throw new Error('Invalid action: '+key);
    result.actions[key]=action;
  }
  return result;
}
// Preserve the previous explicit review opt-in; obsolete actions never turn review on.
function migrateSettings(value) {
  if(!value || typeof value!=='object' || !value.actions || typeof value.actions!=='object')throw new Error('Invalid settings');
  if(!Object.hasOwn(value,'maxNativeRetries'))return normalizeSettings(value);
  const migrated=defaults();
  for(const key of issueKeys){
    const action=value.actions[key];
    if(!['none','log','notify','stop','limit','review'].includes(action))throw new Error('Invalid legacy action: '+key);
    if(action==='review')migrated.actions[key]='review';
  }
  return migrated;
}
function settingsSchema(Rpc = {define: value => value}) {
  const object=properties=>({type:'object',properties,required:Object.keys(properties),additionalProperties:false});
  const config=object({actions:object(Object.fromEntries(issueKeys.map(key=>[key,{type:'string',enum:[...choices[key]]}])))});
  const error=object({method:{type:'string'}});
  const method=(input,output)=>({input,output,errors:{operation_failed:error}});
  return Rpc.define({id:ID,methods:{settings:method(object({}),config),save:method(config,config)},events:{}});
}

// Copyright (c) 2026 ItanBlackwell
// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, see https://mozilla.org/MPL/2.0/.
// Generic update labels adapted from Temp Sanitize (MIT): see LICENSE-Temp-Sanitize.txt.
const locales = ["en","zh","zht","ko","de","es","fr","da","ja","pl","ru","uk","bs","ar","he","no","br","th","tr","hi","nl","id","vi","it","ur","pa","az","fi","sv","am","bg","bn","ca","cs","dv","dz","el","et","fa","fo","hr","hu","hy","is","ka","km","lo","lt","lv","mk","mn","ms","my","ne","ro","si","sk","sl","sq","sr","tg","tk","uz"];
const i18n = {
  "en": {
    "title": "Session Recovery",
    "errorHandling": "Error handling",
    "none": "Nothing",
    "review": "Rephrase",
    "unknown": "Unknown error",
    "updates": "Updates",
    "notify": "Notify me",
    "automatic": "Automatic",
    "manual": "Manual",
    "current": "Up to date",
    "available": "Available",
    "restart": "Restart OpenCode and its server to load the new version.",
    "helpUpdate": "Notify checks daily; Automatic installs verified stable updates; Manual checks on request.",
    "previewOnly": "Preview only",
    "check": "Check",
    "installUpdate": "Update",
    "unavailable": "Unavailable",
    "unsaved": "Unsaved changes",
    "noRelease": "No published stable release",
    "reviewHelp": "Prepare draft for manual review",
    "cyber": "Cybersecurity restriction",
    "policy": "Other content restriction",
    "network": "Connection problem",
    "server": "Provider server unavailable",
    "rate": "Too many requests",
    "auth": "Sign-in or access problem",
    "quota": "Usage limit reached"
  },
  "zh": {
    "title": "会话恢复",
    "errorHandling": "错误处理",
    "none": "不执行任何操作",
    "review": "重新表述",
    "unknown": "未知错误",
    "updates": "更新",
    "notify": "通知我",
    "automatic": "自动",
    "manual": "手动",
    "current": "已是最新版本",
    "available": "可用",
    "restart": "请重启 OpenCode 及其服务器以加载新版本。",
    "helpUpdate": "通知模式每天检查；自动模式安装已验证的稳定更新；手动模式按需检查。",
    "previewOnly": "仅预览",
    "check": "检查",
    "installUpdate": "更新",
    "unavailable": "不可用",
    "unsaved": "有未保存的更改",
    "noRelease": "尚无已发布的稳定版本",
    "reviewHelp": "生成待人工审核的草稿",
    "cyber": "网络安全限制",
    "policy": "其他内容限制",
    "network": "连接问题",
    "server": "服务提供商不可用",
    "rate": "请求过多",
    "auth": "登录或访问问题",
    "quota": "使用额度已耗尽"
  },
  "zht": {
    "title": "工作階段復原",
    "errorHandling": "錯誤處理",
    "none": "不執行任何操作",
    "review": "重新表述",
    "unknown": "未知錯誤",
    "updates": "更新",
    "notify": "通知我",
    "automatic": "自動",
    "manual": "手動",
    "current": "已是最新版本",
    "available": "可用",
    "restart": "請重新啟動 OpenCode 及其伺服器以載入新版本。",
    "helpUpdate": "通知模式每天檢查；自動模式安裝已驗證的穩定更新；手動模式按需檢查。",
    "previewOnly": "僅預覽",
    "check": "檢查",
    "installUpdate": "更新",
    "unavailable": "無法使用",
    "unsaved": "有未儲存的變更",
    "noRelease": "尚無已發布的穩定版本",
    "reviewHelp": "產生待人工審核的草稿",
    "cyber": "網路安全限制",
    "policy": "其他內容限制",
    "network": "連線問題",
    "server": "服務提供者無法使用",
    "rate": "請求過多",
    "auth": "登入或存取問題",
    "quota": "使用額度已耗盡"
  },
  "ko": {
    "title": "세션 복구",
    "errorHandling": "오류 처리",
    "none": "아무 작업도 하지 않음",
    "review": "다시 표현",
    "unknown": "알 수 없는 오류",
    "updates": "업데이트",
    "notify": "알림 받기",
    "automatic": "자동",
    "manual": "수동",
    "current": "최신 상태",
    "available": "사용 가능",
    "restart": "새 버전을 불러오려면 OpenCode와 서버를 다시 시작하세요.",
    "helpUpdate": "알림은 매일 확인, 자동은 검증된 안정 버전 설치, 수동은 요청 시 확인합니다.",
    "previewOnly": "미리 보기만",
    "check": "확인",
    "installUpdate": "업데이트",
    "unavailable": "사용 불가",
    "unsaved": "저장하지 않은 변경 사항",
    "noRelease": "게시된 안정 버전 없음",
    "reviewHelp": "수동 검토용 초안 작성",
    "cyber": "사이버 보안 제한",
    "policy": "기타 콘텐츠 제한",
    "network": "연결 문제",
    "server": "제공자 서버 사용 불가",
    "rate": "요청 과다",
    "auth": "로그인 또는 접근 문제",
    "quota": "사용 한도 도달"
  },
  "de": {
    "title": "Sitzungswiederherstellung",
    "errorHandling": "Fehlerbehandlung",
    "none": "Nichts tun",
    "review": "Umformulieren",
    "unknown": "Unbekannter Fehler",
    "updates": "Updates",
    "notify": "Benachrichtigen",
    "automatic": "Automatisch",
    "manual": "Manuell",
    "current": "Aktuell",
    "available": "Verfügbar",
    "restart": "OpenCode und seinen Server neu starten, um die neue Version zu laden.",
    "helpUpdate": "Benachrichtigen prüft täglich; Automatisch installiert geprüfte stabile Updates; Manuell prüft auf Anfrage.",
    "previewOnly": "Nur Vorschau",
    "check": "Prüfen",
    "installUpdate": "Aktualisieren",
    "unavailable": "Nicht verfügbar",
    "unsaved": "Ungespeicherte Änderungen",
    "noRelease": "Keine stabile Version veröffentlicht",
    "reviewHelp": "Entwurf zur manuellen Prüfung erstellen",
    "cyber": "Cybersicherheitsbeschränkung",
    "policy": "Andere Inhaltsbeschränkung",
    "network": "Verbindungsproblem",
    "server": "Anbieterserver nicht verfügbar",
    "rate": "Zu viele Anfragen",
    "auth": "Anmelde- oder Zugriffsproblem",
    "quota": "Nutzungslimit erreicht"
  },
  "es": {
    "title": "Recuperación de sesiones",
    "errorHandling": "Gestión de errores",
    "none": "No hacer nada",
    "review": "Reformular",
    "unknown": "Error desconocido",
    "updates": "Actualizaciones",
    "notify": "Notificarme",
    "automatic": "Automático",
    "manual": "Manual",
    "current": "Al día",
    "available": "Disponible",
    "restart": "Reinicia OpenCode y su servidor para cargar la nueva versión.",
    "helpUpdate": "Notificar comprueba a diario; Automático instala actualizaciones estables verificadas; Manual comprueba a petición.",
    "previewOnly": "Solo simulación",
    "check": "Comprobar",
    "installUpdate": "Actualizar",
    "unavailable": "No disponible",
    "unsaved": "Cambios sin guardar",
    "noRelease": "No hay una versión estable publicada",
    "reviewHelp": "Preparar borrador para revisión manual",
    "cyber": "Restricción de ciberseguridad",
    "policy": "Otra restricción de contenido",
    "network": "Problema de conexión",
    "server": "Servidor del proveedor no disponible",
    "rate": "Demasiadas solicitudes",
    "auth": "Problema de inicio de sesión o acceso",
    "quota": "Límite de uso alcanzado"
  },
  "fr": {
    "title": "Récupération des sessions",
    "errorHandling": "Gestion des erreurs",
    "none": "Ne rien faire",
    "review": "Reformuler",
    "unknown": "Erreur inconnue",
    "updates": "Mises à jour",
    "notify": "Me notifier",
    "automatic": "Automatique",
    "manual": "Manuel",
    "current": "À jour",
    "available": "Disponible",
    "restart": "Redémarrez OpenCode et son serveur pour charger la nouvelle version.",
    "helpUpdate": "Notification : vérification quotidienne ; Automatique : installation des mises à jour stables vérifiées ; Manuel : à la demande.",
    "previewOnly": "Simulation uniquement",
    "check": "Vérifier",
    "installUpdate": "Mettre à jour",
    "unavailable": "Indisponible",
    "unsaved": "Modifications non enregistrées",
    "noRelease": "Aucune version stable publiée",
    "reviewHelp": "Préparer un brouillon à vérifier manuellement",
    "cyber": "Restriction de cybersécurité",
    "policy": "Autre restriction de contenu",
    "network": "Problème de connexion",
    "server": "Serveur du fournisseur indisponible",
    "rate": "Trop de requêtes",
    "auth": "Problème de connexion au compte ou d’accès",
    "quota": "Limite d’utilisation atteinte"
  },
  "da": {
    "title": "Sessionsgendannelse",
    "errorHandling": "Fejlhåndtering",
    "none": "Gør intet",
    "review": "Omformuler",
    "unknown": "Ukendt fejl",
    "updates": "Opdateringer",
    "notify": "Giv besked",
    "automatic": "Automatisk",
    "manual": "Manuel",
    "current": "Opdateret",
    "available": "Tilgængelig",
    "restart": "Genstart OpenCode og serveren for at indlæse den nye version.",
    "helpUpdate": "Giv besked tjekker dagligt; Automatisk installerer verificerede stabile opdateringer; Manuel tjekker på anmodning.",
    "previewOnly": "Kun forhåndsvisning",
    "check": "Kontrollér",
    "installUpdate": "Opdater",
    "unavailable": "Ikke tilgængelig",
    "unsaved": "Ændringer ikke gemt",
    "noRelease": "Ingen stabil version udgivet",
    "reviewHelp": "Lav udkast til manuel gennemgang",
    "cyber": "Cybersikkerhedsbegrænsning",
    "policy": "Anden indholdsbegrænsning",
    "network": "Forbindelsesproblem",
    "server": "Udbyderens server er utilgængelig",
    "rate": "For mange anmodninger",
    "auth": "Login- eller adgangsproblem",
    "quota": "Brugsgrænse nået"
  },
  "ja": {
    "title": "セッション復旧",
    "errorHandling": "エラー処理",
    "none": "何もしない",
    "review": "言い換える",
    "unknown": "不明なエラー",
    "updates": "更新",
    "notify": "通知する",
    "automatic": "自動",
    "manual": "手動",
    "current": "最新",
    "available": "利用可能",
    "restart": "新しいバージョンを読み込むには OpenCode とサーバーを再起動してください。",
    "helpUpdate": "通知は毎日確認、自動は検証済みの安定版をインストール、手動は要求時に確認します。",
    "previewOnly": "プレビューのみ",
    "check": "確認",
    "installUpdate": "更新",
    "unavailable": "利用不可",
    "unsaved": "未保存の変更",
    "noRelease": "公開済みの安定版はありません",
    "reviewHelp": "手動確認用の下書きを作成",
    "cyber": "サイバーセキュリティ上の制限",
    "policy": "その他のコンテンツ制限",
    "network": "接続の問題",
    "server": "プロバイダーのサーバーが利用不可",
    "rate": "リクエストが多すぎる",
    "auth": "ログインまたはアクセスの問題",
    "quota": "利用上限に到達"
  },
  "pl": {
    "title": "Odzyskiwanie sesji",
    "errorHandling": "Obsługa błędów",
    "none": "Nic nie rób",
    "review": "Przeformułuj",
    "unknown": "Nieznany błąd",
    "updates": "Aktualizacje",
    "notify": "Powiadamiaj",
    "automatic": "Automatycznie",
    "manual": "Ręcznie",
    "current": "Aktualne",
    "available": "Dostępne",
    "restart": "Uruchom ponownie OpenCode i jego serwer, aby wczytać nową wersję.",
    "helpUpdate": "Powiadamiaj sprawdza codziennie; Automatycznie instaluje zweryfikowane stabilne aktualizacje; Ręcznie sprawdza na żądanie.",
    "previewOnly": "Tylko podgląd",
    "check": "Sprawdź",
    "installUpdate": "Aktualizuj",
    "unavailable": "Niedostępne",
    "unsaved": "Niezapisane zmiany",
    "noRelease": "Brak opublikowanej stabilnej wersji",
    "reviewHelp": "Przygotuj szkic do ręcznej weryfikacji",
    "cyber": "Ograniczenie cyberbezpieczeństwa",
    "policy": "Inne ograniczenie treści",
    "network": "Problem z połączeniem",
    "server": "Serwer dostawcy niedostępny",
    "rate": "Zbyt wiele żądań",
    "auth": "Problem z logowaniem lub dostępem",
    "quota": "Osiągnięto limit użycia"
  },
  "ru": {
    "title": "Восстановление сессий",
    "errorHandling": "Обработка ошибок",
    "none": "Ничего",
    "review": "Переформулировать",
    "unknown": "Неизвестная ошибка",
    "updates": "Обновления",
    "notify": "Уведомлять",
    "automatic": "Автоматически",
    "manual": "Вручную",
    "current": "Актуальная версия",
    "available": "Доступно",
    "restart": "Перезапусти OpenCode и его сервер для загрузки новой версии.",
    "helpUpdate": "Уведомлять: ежедневная проверка; Автоматически: установка проверенных стабильных версий; Вручную: проверка по запросу.",
    "previewOnly": "Только предпросмотр",
    "check": "Проверить",
    "installUpdate": "Обновить",
    "unavailable": "Недоступно",
    "unsaved": "Несохранённые изменения",
    "noRelease": "Стабильные релизы пока не опубликованы",
    "reviewHelp": "Подготовить черновик для ручной проверки",
    "cyber": "Ограничение безопасности (Cyber Policy)",
    "policy": "Другие ограничения контента",
    "network": "Проблема с интернет-соединением",
    "server": "Сервер провайдера недоступен",
    "rate": "Слишком много запросов",
    "auth": "Ошибка авторизации или доступа",
    "quota": "Исчерпан лимит использования"
  },
  "uk": {
    "title": "Відновлення сеансів",
    "errorHandling": "Обробка помилок",
    "none": "Нічого не робити",
    "review": "Переформулювати",
    "unknown": "Невідома помилка",
    "updates": "Оновлення",
    "notify": "Сповіщати",
    "automatic": "Автоматично",
    "manual": "Вручну",
    "current": "Актуальна версія",
    "available": "Доступно",
    "restart": "Перезапустіть OpenCode та його сервер, щоб завантажити нову версію.",
    "helpUpdate": "Сповіщати перевіряє щодня; Автоматично встановлює перевірені стабільні оновлення; Вручну перевіряє на запит.",
    "previewOnly": "Лише перегляд",
    "check": "Перевірити",
    "installUpdate": "Оновити",
    "unavailable": "Недоступно",
    "unsaved": "Незбережені зміни",
    "noRelease": "Стабільні випуски ще не опубліковано",
    "reviewHelp": "Підготувати чернетку для ручної перевірки",
    "cyber": "Обмеження кібербезпеки",
    "policy": "Інші обмеження вмісту",
    "network": "Проблема з підключенням",
    "server": "Сервер постачальника недоступний",
    "rate": "Забагато запитів",
    "auth": "Проблема входу або доступу",
    "quota": "Вичерпано ліміт використання"
  },
  "bs": {
    "title": "Oporavak sesije",
    "errorHandling": "Obrada grešaka",
    "none": "Ne radi ništa",
    "review": "Preformuliši",
    "unknown": "Nepoznata greška",
    "updates": "Ažuriranja",
    "notify": "Obavijesti me",
    "automatic": "Automatski",
    "manual": "Ručno",
    "current": "Ažurno",
    "available": "Dostupno",
    "restart": "Ponovo pokrenite OpenCode i njegov server za učitavanje nove verzije.",
    "helpUpdate": "Obavijesti provjerava dnevno; Automatski instalira provjerena stabilna ažuriranja; Ručno provjerava na zahtjev.",
    "previewOnly": "Samo pregled",
    "check": "Provjeri",
    "installUpdate": "Ažuriraj",
    "unavailable": "Nedostupno",
    "unsaved": "Nesačuvane izmjene",
    "noRelease": "Nema objavljene stabilne verzije",
    "reviewHelp": "Pripremi nacrt za ručni pregled",
    "cyber": "Ograničenje kibernetičke sigurnosti",
    "policy": "Drugo ograničenje sadržaja",
    "network": "Problem s vezom",
    "server": "Server pružaoca nije dostupan",
    "rate": "Previše zahtjeva",
    "auth": "Problem s prijavom ili pristupom",
    "quota": "Dostignuto ograničenje korištenja"
  },
  "ar": {
    "title": "استعادة الجلسة",
    "errorHandling": "معالجة الأخطاء",
    "none": "عدم اتخاذ أي إجراء",
    "review": "إعادة الصياغة",
    "unknown": "خطأ غير معروف",
    "updates": "التحديثات",
    "notify": "أبلغني",
    "automatic": "تلقائي",
    "manual": "يدوي",
    "current": "محدّث",
    "available": "متاح",
    "restart": "أعد تشغيل OpenCode وخادمه لتحميل الإصدار الجديد.",
    "helpUpdate": "الإبلاغ يتحقق يومياً؛ التلقائي يثبت التحديثات المستقرة المتحقق منها؛ اليدوي يتحقق عند الطلب.",
    "previewOnly": "معاينة فقط",
    "check": "تحقق",
    "installUpdate": "حدّث",
    "unavailable": "غير متاح",
    "unsaved": "تغييرات غير محفوظة",
    "noRelease": "لا يوجد إصدار مستقر منشور",
    "reviewHelp": "إعداد مسودة للمراجعة اليدوية",
    "cyber": "قيد الأمن السيبراني",
    "policy": "قيد آخر على المحتوى",
    "network": "مشكلة في الاتصال",
    "server": "خادم المزود غير متاح",
    "rate": "طلبات كثيرة جدًا",
    "auth": "مشكلة تسجيل الدخول أو الوصول",
    "quota": "تم بلوغ حد الاستخدام"
  },
  "he": {
    "title": "שחזור הפעלה",
    "errorHandling": "טיפול בשגיאות",
    "none": "ללא פעולה",
    "review": "ניסוח מחדש",
    "unknown": "שגיאה לא ידועה",
    "updates": "עדכונים",
    "notify": "הודע לי",
    "automatic": "אוטומטי",
    "manual": "ידני",
    "current": "מעודכן",
    "available": "זמין",
    "restart": "יש להפעיל מחדש את OpenCode ואת השרת שלו כדי לטעון את הגרסה החדשה.",
    "helpUpdate": "הודעה בודקת מדי יום; אוטומטי מתקין עדכונים יציבים מאומתים; ידני בודק לפי בקשה.",
    "previewOnly": "תצוגה מקדימה בלבד",
    "check": "בדוק",
    "installUpdate": "עדכן",
    "unavailable": "לא זמין",
    "unsaved": "שינויים שלא נשמרו",
    "noRelease": "לא פורסמה גרסה יציבה",
    "reviewHelp": "הכנת טיוטה לבדיקה ידנית",
    "cyber": "הגבלת אבטחת סייבר",
    "policy": "הגבלת תוכן אחרת",
    "network": "בעיית חיבור",
    "server": "שרת הספק אינו זמין",
    "rate": "יותר מדי בקשות",
    "auth": "בעיית כניסה או גישה",
    "quota": "מגבלת השימוש נוצלה"
  },
  "no": {
    "title": "Øktgjenoppretting",
    "errorHandling": "Feilhåndtering",
    "none": "Gjør ingenting",
    "review": "Omformuler",
    "unknown": "Ukjent feil",
    "updates": "Oppdateringer",
    "notify": "Varsle meg",
    "automatic": "Automatisk",
    "manual": "Manuelt",
    "current": "Oppdatert",
    "available": "Tilgjengelig",
    "restart": "Start OpenCode og serveren på nytt for å laste den nye versjonen.",
    "helpUpdate": "Varsle sjekker daglig; Automatisk installerer verifiserte stabile oppdateringer; Manuelt sjekker på forespørsel.",
    "previewOnly": "Kun forhåndsvisning",
    "check": "Sjekk",
    "installUpdate": "Oppdater",
    "unavailable": "Utilgjengelig",
    "unsaved": "Ulagrede endringer",
    "noRelease": "Ingen publisert stabil versjon",
    "reviewHelp": "Lag utkast for manuell gjennomgang",
    "cyber": "Cybersikkerhetsbegrensning",
    "policy": "Annen innholdsbegrensning",
    "network": "Tilkoblingsproblem",
    "server": "Leverandørens server er utilgjengelig",
    "rate": "For mange forespørsler",
    "auth": "Påloggings- eller tilgangsproblem",
    "quota": "Bruksgrensen er nådd"
  },
  "br": {
    "title": "Recuperação de sessões",
    "errorHandling": "Tratamento de erros",
    "none": "Não fazer nada",
    "review": "Reformular",
    "unknown": "Erro desconhecido",
    "updates": "Atualizações",
    "notify": "Notificar-me",
    "automatic": "Automático",
    "manual": "Manual",
    "current": "Atualizado",
    "available": "Disponível",
    "restart": "Reinicie o OpenCode e seu servidor para carregar a nova versão.",
    "helpUpdate": "Notificar verifica diariamente; Automático instala atualizações estáveis verificadas; Manual verifica sob demanda.",
    "previewOnly": "Apenas simulação",
    "check": "Verificar",
    "installUpdate": "Atualizar",
    "unavailable": "Indisponível",
    "unsaved": "Alterações não salvas",
    "noRelease": "Nenhuma versão estável publicada",
    "reviewHelp": "Preparar rascunho para revisão manual",
    "cyber": "Restrição de segurança cibernética",
    "policy": "Outra restrição de conteúdo",
    "network": "Problema de conexão",
    "server": "Servidor do provedor indisponível",
    "rate": "Solicitações demais",
    "auth": "Problema de login ou acesso",
    "quota": "Limite de uso atingido"
  },
  "th": {
    "title": "การกู้คืนเซสชัน",
    "errorHandling": "การจัดการข้อผิดพลาด",
    "none": "ไม่ดำเนินการ",
    "review": "เรียบเรียงใหม่",
    "unknown": "ข้อผิดพลาดที่ไม่ทราบ",
    "updates": "อัปเดต",
    "notify": "แจ้งเตือนฉัน",
    "automatic": "อัตโนมัติ",
    "manual": "ด้วยตนเอง",
    "current": "เป็นเวอร์ชันล่าสุด",
    "available": "พร้อมใช้งาน",
    "restart": "เริ่ม OpenCode และเซิร์ฟเวอร์ใหม่เพื่อโหลดเวอร์ชันใหม่",
    "helpUpdate": "แจ้งเตือนตรวจสอบทุกวัน อัตโนมัติติดตั้งอัปเดตเสถียรที่ตรวจสอบแล้ว ด้วยตนเองตรวจสอบเมื่อร้องขอ",
    "previewOnly": "ดูตัวอย่างเท่านั้น",
    "check": "ตรวจสอบ",
    "installUpdate": "อัปเดต",
    "unavailable": "ไม่พร้อมใช้งาน",
    "unsaved": "การเปลี่ยนแปลงที่ยังไม่ได้บันทึก",
    "noRelease": "ยังไม่มีรุ่นเสถียรที่เผยแพร่",
    "reviewHelp": "จัดทำร่างเพื่อตรวจสอบด้วยตนเอง",
    "cyber": "ข้อจำกัดด้านความปลอดภัยไซเบอร์",
    "policy": "ข้อจำกัดเนื้อหาอื่น",
    "network": "ปัญหาการเชื่อมต่อ",
    "server": "เซิร์ฟเวอร์ผู้ให้บริการไม่พร้อมใช้งาน",
    "rate": "คำขอมากเกินไป",
    "auth": "ปัญหาการเข้าสู่ระบบหรือการเข้าถึง",
    "quota": "ถึงขีดจำกัดการใช้งาน"
  },
  "tr": {
    "title": "Oturum kurtarma",
    "errorHandling": "Hata işleme",
    "none": "Hiçbir şey yapma",
    "review": "Yeniden ifade et",
    "unknown": "Bilinmeyen hata",
    "updates": "Güncellemeler",
    "notify": "Bildir",
    "automatic": "Otomatik",
    "manual": "Elle",
    "current": "Güncel",
    "available": "Mevcut",
    "restart": "Yeni sürümü yüklemek için OpenCode ve sunucusunu yeniden başlatın.",
    "helpUpdate": "Bildir günlük kontrol eder; Otomatik doğrulanmış kararlı güncellemeleri kurar; Elle istek üzerine kontrol eder.",
    "previewOnly": "Yalnızca önizleme",
    "check": "Kontrol et",
    "installUpdate": "Güncelle",
    "unavailable": "Kullanılamıyor",
    "unsaved": "Kaydedilmemiş değişiklikler",
    "noRelease": "Yayımlanmış kararlı sürüm yok",
    "reviewHelp": "Elle inceleme için taslak hazırla",
    "cyber": "Siber güvenlik kısıtlaması",
    "policy": "Diğer içerik kısıtlaması",
    "network": "Bağlantı sorunu",
    "server": "Sağlayıcı sunucusu kullanılamıyor",
    "rate": "Çok fazla istek",
    "auth": "Oturum açma veya erişim sorunu",
    "quota": "Kullanım sınırına ulaşıldı"
  },
  "hi": {
    "title": "सत्र पुनर्प्राप्ति",
    "errorHandling": "त्रुटि प्रबंधन",
    "none": "कुछ न करें",
    "review": "दोबारा लिखें",
    "unknown": "अज्ञात त्रुटि",
    "updates": "अपडेट",
    "notify": "मुझे सूचित करें",
    "automatic": "स्वचालित",
    "manual": "मैन्युअल",
    "current": "अद्यतित",
    "available": "उपलब्ध",
    "restart": "नया संस्करण लोड करने के लिए OpenCode और उसके सर्वर को पुनः शुरू करें।",
    "helpUpdate": "सूचना मोड रोज़ जाँचता है; स्वचालित मोड सत्यापित स्थिर अपडेट लगाता है; मैन्युअल मोड अनुरोध पर जाँचता है।",
    "previewOnly": "केवल पूर्वावलोकन",
    "check": "जाँचें",
    "installUpdate": "अपडेट करें",
    "unavailable": "अनुपलब्ध",
    "unsaved": "सहेजे नहीं गए बदलाव",
    "noRelease": "कोई स्थिर संस्करण प्रकाशित नहीं है",
    "reviewHelp": "मैन्युअल समीक्षा के लिए मसौदा तैयार करें",
    "cyber": "साइबर सुरक्षा प्रतिबंध",
    "policy": "अन्य सामग्री प्रतिबंध",
    "network": "कनेक्शन की समस्या",
    "server": "प्रदाता सर्वर उपलब्ध नहीं",
    "rate": "बहुत अधिक अनुरोध",
    "auth": "लॉगिन या पहुँच की समस्या",
    "quota": "उपयोग सीमा समाप्त"
  },
  "nl": {
    "title": "Sessieherstel",
    "errorHandling": "Foutafhandeling",
    "none": "Niets doen",
    "review": "Herformuleren",
    "unknown": "Onbekende fout",
    "updates": "Updates",
    "notify": "Melden",
    "automatic": "Automatisch",
    "manual": "Handmatig",
    "current": "Bijgewerkt",
    "available": "Beschikbaar",
    "restart": "Herstart OpenCode en de server om de nieuwe versie te laden.",
    "helpUpdate": "Melden controleert dagelijks; Automatisch installeert geverifieerde stabiele updates; Handmatig controleert op verzoek.",
    "previewOnly": "Alleen voorbeeld",
    "check": "Controleren",
    "installUpdate": "Bijwerken",
    "unavailable": "Niet beschikbaar",
    "unsaved": "Niet-opgeslagen wijzigingen",
    "noRelease": "Geen stabiele versie gepubliceerd",
    "reviewHelp": "Concept voor handmatige controle maken",
    "cyber": "Cyberbeveiligingsbeperking",
    "policy": "Andere inhoudsbeperking",
    "network": "Verbindingsprobleem",
    "server": "Server van aanbieder niet beschikbaar",
    "rate": "Te veel verzoeken",
    "auth": "Aanmeldings- of toegangsprobleem",
    "quota": "Gebruikslimiet bereikt"
  },
  "id": {
    "title": "Pemulihan sesi",
    "errorHandling": "Penanganan kesalahan",
    "none": "Jangan lakukan apa pun",
    "review": "Rumuskan ulang",
    "unknown": "Kesalahan tidak dikenal",
    "updates": "Pembaruan",
    "notify": "Beri tahu saya",
    "automatic": "Otomatis",
    "manual": "Manual",
    "current": "Terbaru",
    "available": "Tersedia",
    "restart": "Mulai ulang OpenCode dan servernya untuk memuat versi baru.",
    "helpUpdate": "Notifikasi memeriksa harian; Otomatis memasang pembaruan stabil terverifikasi; Manual memeriksa sesuai permintaan.",
    "previewOnly": "Hanya pratinjau",
    "check": "Periksa",
    "installUpdate": "Perbarui",
    "unavailable": "Tidak tersedia",
    "unsaved": "Perubahan belum disimpan",
    "noRelease": "Belum ada rilis stabil",
    "reviewHelp": "Siapkan draf untuk tinjauan manual",
    "cyber": "Pembatasan keamanan siber",
    "policy": "Pembatasan konten lainnya",
    "network": "Masalah koneksi",
    "server": "Server penyedia tidak tersedia",
    "rate": "Terlalu banyak permintaan",
    "auth": "Masalah masuk atau akses",
    "quota": "Batas penggunaan tercapai"
  },
  "vi": {
    "title": "Khôi phục phiên",
    "errorHandling": "Xử lý lỗi",
    "none": "Không làm gì",
    "review": "Diễn đạt lại",
    "unknown": "Lỗi không xác định",
    "updates": "Cập nhật",
    "notify": "Thông báo cho tôi",
    "automatic": "Tự động",
    "manual": "Thủ công",
    "current": "Đã cập nhật",
    "available": "Có sẵn",
    "restart": "Khởi động lại OpenCode và máy chủ để tải phiên bản mới.",
    "helpUpdate": "Thông báo kiểm tra hằng ngày; Tự động cài bản ổn định đã xác minh; Thủ công kiểm tra khi yêu cầu.",
    "previewOnly": "Chỉ xem trước",
    "check": "Kiểm tra",
    "installUpdate": "Cập nhật",
    "unavailable": "Không khả dụng",
    "unsaved": "Thay đổi chưa lưu",
    "noRelease": "Chưa có bản phát hành ổn định",
    "reviewHelp": "Tạo bản nháp để xem xét thủ công",
    "cyber": "Hạn chế an ninh mạng",
    "policy": "Hạn chế nội dung khác",
    "network": "Sự cố kết nối",
    "server": "Máy chủ nhà cung cấp không khả dụng",
    "rate": "Quá nhiều yêu cầu",
    "auth": "Sự cố đăng nhập hoặc truy cập",
    "quota": "Đã đạt giới hạn sử dụng"
  },
  "it": {
    "title": "Ripristino sessioni",
    "errorHandling": "Gestione degli errori",
    "none": "Non fare nulla",
    "review": "Riformula",
    "unknown": "Errore sconosciuto",
    "updates": "Aggiornamenti",
    "notify": "Avvisami",
    "automatic": "Automatico",
    "manual": "Manuale",
    "current": "Aggiornato",
    "available": "Disponibile",
    "restart": "Riavvia OpenCode e il suo server per caricare la nuova versione.",
    "helpUpdate": "Avvisami verifica ogni giorno; Automatico installa aggiornamenti stabili verificati; Manuale verifica su richiesta.",
    "previewOnly": "Solo anteprima",
    "check": "Verifica",
    "installUpdate": "Aggiorna",
    "unavailable": "Non disponibile",
    "unsaved": "Modifiche non salvate",
    "noRelease": "Nessuna versione stabile pubblicata",
    "reviewHelp": "Prepara una bozza da verificare manualmente",
    "cyber": "Restrizione di sicurezza informatica",
    "policy": "Altra restrizione sui contenuti",
    "network": "Problema di connessione",
    "server": "Server del provider non disponibile",
    "rate": "Troppe richieste",
    "auth": "Problema di accesso o autenticazione",
    "quota": "Limite di utilizzo raggiunto"
  },
  "ur": {
    "title": "سیشن کی بحالی",
    "errorHandling": "خرابیوں کا انتظام",
    "none": "کچھ نہ کریں",
    "review": "دوبارہ عبارت لکھیں",
    "unknown": "نامعلوم خرابی",
    "updates": "اپ ڈیٹس",
    "notify": "مجھے مطلع کریں",
    "automatic": "خودکار",
    "manual": "دستی",
    "current": "تازہ ترین",
    "available": "دستیاب",
    "restart": "نیا ورژن لوڈ کرنے کے لیے OpenCode اور اس کا سرور دوبارہ شروع کریں۔",
    "helpUpdate": "اطلاع روزانہ جانچتی ہے؛ خودکار تصدیق شدہ مستحکم اپ ڈیٹس نصب کرتا ہے؛ دستی درخواست پر جانچتا ہے۔",
    "previewOnly": "صرف پیش منظر",
    "check": "جانچیں",
    "installUpdate": "اپ ڈیٹ کریں",
    "unavailable": "دستیاب نہیں",
    "unsaved": "غیر محفوظ تبدیلیاں",
    "noRelease": "کوئی مستحکم ورژن شائع نہیں ہوا",
    "reviewHelp": "دستی جائزے کے لیے مسودہ تیار کریں",
    "cyber": "سائبر سکیورٹی پابندی",
    "policy": "مواد پر دوسری پابندی",
    "network": "کنکشن کا مسئلہ",
    "server": "فراہم کنندہ کا سرور دستیاب نہیں",
    "rate": "بہت زیادہ درخواستیں",
    "auth": "لاگ ان یا رسائی کا مسئلہ",
    "quota": "استعمال کی حد پوری ہو گئی"
  },
  "pa": {
    "title": "ਸੈਸ਼ਨ ਮੁੜ-ਬਹਾਲੀ",
    "errorHandling": "ਗਲਤੀਆਂ ਦਾ ਪ੍ਰਬੰਧਨ",
    "none": "ਕੁਝ ਨਾ ਕਰੋ",
    "review": "ਮੁੜ ਲਿਖੋ",
    "unknown": "ਅਣਜਾਣ ਗਲਤੀ",
    "updates": "اپ ڈیٹس",
    "notify": "مینوں دسو",
    "automatic": "خودکار",
    "manual": "ہتھیں",
    "current": "تازہ ترین",
    "available": "دستیاب",
    "restart": "نواں ورژن لوڈ کرن لئی OpenCode تے اوہدا سرور دوبارہ شروع کرو۔",
    "helpUpdate": "اطلاع روز چیک کردی اے؛ خودکار تصدیق شدہ مستحکم اپ ڈیٹس نصب کردا اے؛ ہتھیں منگ تے چیک ہوندا اے۔",
    "previewOnly": "صرف پیش منظر",
    "check": "چیک کرو",
    "installUpdate": "اپ ڈیٹ کرو",
    "unavailable": "دستیاب نئیں",
    "unsaved": "محفوظ نہ کیتیاں تبدیلیاں",
    "noRelease": "ਕੋਈ ਸਥਿਰ ਵਰਜਨ ਜਾਰੀ ਨਹੀਂ ਹੋਇਆ",
    "reviewHelp": "ਹੱਥੀਂ ਸਮੀਖਿਆ ਲਈ ਖਰੜਾ ਤਿਆਰ ਕਰੋ",
    "cyber": "ਸਾਈਬਰ ਸੁਰੱਖਿਆ ਪਾਬੰਦੀ",
    "policy": "ਹੋਰ ਸਮੱਗਰੀ ਪਾਬੰਦੀ",
    "network": "ਕਨੈਕਸ਼ਨ ਦੀ ਸਮੱਸਿਆ",
    "server": "ਪ੍ਰਦਾਤਾ ਦਾ ਸਰਵਰ ਉਪਲਬਧ ਨਹੀਂ",
    "rate": "ਬਹੁਤ ਜ਼ਿਆਦਾ ਬੇਨਤੀਆਂ",
    "auth": "ਲੌਗਇਨ ਜਾਂ ਪਹੁੰਚ ਦੀ ਸਮੱਸਿਆ",
    "quota": "ਵਰਤੋਂ ਦੀ ਹੱਦ ਪੂਰੀ ਹੋ ਗਈ"
  },
  "az": {
    "title": "Sessiyanın bərpası",
    "errorHandling": "Xətaların emalı",
    "none": "Heç nə etmə",
    "review": "Yenidən ifadə et",
    "unknown": "Naməlum xəta",
    "updates": "Yeniləmələr",
    "notify": "Bildiriş ver",
    "automatic": "Avtomatik",
    "manual": "Əl ilə",
    "current": "Aktualdır",
    "available": "Mövcuddur",
    "restart": "Yeni versiyanı yükləmək üçün OpenCode və serverini yenidən başladın.",
    "helpUpdate": "Bildiriş gündəlik yoxlayır; Avtomatik yoxlanmış sabit yeniləmələri quraşdırır; Əl ilə sorğu üzrə yoxlayır.",
    "previewOnly": "Yalnız ön baxış",
    "check": "Yoxla",
    "installUpdate": "Yenilə",
    "unavailable": "Mövcud deyil",
    "unsaved": "Saxlanmamış dəyişikliklər",
    "noRelease": "Sabit versiya dərc edilməyib",
    "reviewHelp": "Əl ilə yoxlama üçün qaralama hazırla",
    "cyber": "Kibertəhlükəsizlik məhdudiyyəti",
    "policy": "Digər məzmun məhdudiyyəti",
    "network": "Bağlantı problemi",
    "server": "Təchizatçının serveri əlçatan deyil",
    "rate": "Həddən artıq sorğu",
    "auth": "Giriş və ya icazə problemi",
    "quota": "İstifadə limitinə çatılıb"
  },
  "fi": {
    "title": "Istunnon palautus",
    "errorHandling": "Virheiden käsittely",
    "none": "Älä tee mitään",
    "review": "Muotoile uudelleen",
    "unknown": "Tuntematon virhe",
    "updates": "Päivitykset",
    "notify": "Ilmoita",
    "automatic": "Automaattinen",
    "manual": "Manuaalinen",
    "current": "Ajan tasalla",
    "available": "Saatavilla",
    "restart": "Käynnistä OpenCode ja sen palvelin uudelleen uuden version lataamiseksi.",
    "helpUpdate": "Ilmoita tarkistaa päivittäin; Automaattinen asentaa vahvistetut vakaat päivitykset; Manuaalinen tarkistaa pyydettäessä.",
    "previewOnly": "Vain esikatselu",
    "check": "Tarkista",
    "installUpdate": "Päivitä",
    "unavailable": "Ei saatavilla",
    "unsaved": "Tallentamattomat muutokset",
    "noRelease": "Vakaata versiota ei ole julkaistu",
    "reviewHelp": "Valmistele luonnos manuaaliseen tarkastukseen",
    "cyber": "Kyberturvallisuusrajoitus",
    "policy": "Muu sisältörajoitus",
    "network": "Yhteysongelma",
    "server": "Palveluntarjoajan palvelin ei ole käytettävissä",
    "rate": "Liikaa pyyntöjä",
    "auth": "Kirjautumis- tai käyttöoikeusongelma",
    "quota": "Käyttöraja saavutettu"
  },
  "sv": {
    "title": "Sessionsåterställning",
    "errorHandling": "Felhantering",
    "none": "Gör ingenting",
    "review": "Formulera om",
    "unknown": "Okänt fel",
    "updates": "Uppdateringar",
    "notify": "Meddela mig",
    "automatic": "Automatiskt",
    "manual": "Manuellt",
    "current": "Uppdaterad",
    "available": "Tillgänglig",
    "restart": "Starta om OpenCode och dess server för att ladda den nya versionen.",
    "helpUpdate": "Meddela kontrollerar dagligen; Automatiskt installerar verifierade stabila uppdateringar; Manuellt kontrollerar på begäran.",
    "previewOnly": "Endast förhandsvisning",
    "check": "Kontrollera",
    "installUpdate": "Uppdatera",
    "unavailable": "Otillgänglig",
    "unsaved": "Osparade ändringar",
    "noRelease": "Ingen stabil version publicerad",
    "reviewHelp": "Skapa utkast för manuell granskning",
    "cyber": "Cybersäkerhetsbegränsning",
    "policy": "Annan innehållsbegränsning",
    "network": "Anslutningsproblem",
    "server": "Leverantörens server är inte tillgänglig",
    "rate": "För många förfrågningar",
    "auth": "Inloggnings- eller åtkomstproblem",
    "quota": "Användningsgränsen har nåtts"
  },
  "am": {
    "title": "ክፍለ ጊዜ መልሶ ማግኘት",
    "errorHandling": "ስህተት አያያዝ",
    "none": "ምንም አታድርግ",
    "review": "በአዲስ መልክ ጻፍ",
    "unknown": "ያልታወቀ ስህተት",
    "updates": "ዝማኔዎች",
    "notify": "አሳውቀኝ",
    "automatic": "ራስ-ሰር",
    "manual": "በእጅ",
    "current": "ዘምኗል",
    "available": "ይገኛል",
    "restart": "አዲሱን ስሪት ለመጫን OpenCode እና ሰርቨሩን ዳግም ያስጀምሩ።",
    "helpUpdate": "ማሳወቂያ በየቀኑ ይፈትሻል፤ ራስ-ሰር የተረጋገጡ የተረጋጋ ዝማኔዎችን ይጭናል፤ በእጅ ሲጠየቅ ይፈትሻል።",
    "previewOnly": "ቅድመ ዕይታ ብቻ",
    "check": "ፈትሽ",
    "installUpdate": "አዘምን",
    "unavailable": "አይገኝም",
    "unsaved": "ያልተቀመጡ ለውጦች",
    "noRelease": "የተለቀቀ የተረጋጋ ስሪት የለም",
    "reviewHelp": "ለሰው ግምገማ ረቂቅ አዘጋጅ",
    "cyber": "የሳይበር ደህንነት ገደብ",
    "policy": "ሌላ የይዘት ገደብ",
    "network": "የግንኙነት ችግር",
    "server": "የአቅራቢው አገልጋይ አይገኝም",
    "rate": "በጣም ብዙ ጥያቄዎች",
    "auth": "የመግቢያ ወይም መዳረሻ ችግር",
    "quota": "የአጠቃቀም ገደብ ደርሷል"
  },
  "bg": {
    "title": "Възстановяване на сесии",
    "errorHandling": "Обработка на грешки",
    "none": "Без действие",
    "review": "Преформулирай",
    "unknown": "Неизвестна грешка",
    "updates": "Обновявания",
    "notify": "Известявай ме",
    "automatic": "Автоматично",
    "manual": "Ръчно",
    "current": "Актуално",
    "available": "Налично",
    "restart": "Рестартирайте OpenCode и сървъра му, за да заредите новата версия.",
    "helpUpdate": "Известяване проверява ежедневно; Автоматично инсталира проверени стабилни обновявания; Ръчно проверява при поискване.",
    "previewOnly": "Само преглед",
    "check": "Провери",
    "installUpdate": "Обнови",
    "unavailable": "Недостъпно",
    "unsaved": "Незапазени промени",
    "noRelease": "Няма публикувана стабилна версия",
    "reviewHelp": "Подготви чернова за ръчен преглед",
    "cyber": "Ограничение за киберсигурност",
    "policy": "Друго ограничение на съдържанието",
    "network": "Проблем с връзката",
    "server": "Сървърът на доставчика е недостъпен",
    "rate": "Твърде много заявки",
    "auth": "Проблем с входа или достъпа",
    "quota": "Достигнат лимит за използване"
  },
  "bn": {
    "title": "সেশন পুনরুদ্ধার",
    "errorHandling": "ত্রুটি পরিচালনা",
    "none": "কিছু করবেন না",
    "review": "পুনর্লিখুন",
    "unknown": "অজানা ত্রুটি",
    "updates": "আপডেট",
    "notify": "আমাকে জানান",
    "automatic": "স্বয়ংক্রিয়",
    "manual": "ম্যানুয়াল",
    "current": "হালনাগাদ",
    "available": "উপলব্ধ",
    "restart": "নতুন সংস্করণ লোড করতে OpenCode ও তার সার্ভার পুনরায় চালু করুন।",
    "helpUpdate": "বিজ্ঞপ্তি প্রতিদিন পরীক্ষা করে; স্বয়ংক্রিয় যাচাইকৃত স্থিতিশীল আপডেট ইনস্টল করে; ম্যানুয়াল অনুরোধে পরীক্ষা করে।",
    "previewOnly": "শুধু পূর্বরূপ",
    "check": "পরীক্ষা করুন",
    "installUpdate": "আপডেট করুন",
    "unavailable": "অনুপলব্ধ",
    "unsaved": "অসংরক্ষিত পরিবর্তন",
    "noRelease": "কোনো স্থিতিশীল সংস্করণ প্রকাশিত হয়নি",
    "reviewHelp": "ম্যানুয়াল পর্যালোচনার জন্য খসড়া তৈরি করুন",
    "cyber": "সাইবার নিরাপত্তার সীমাবদ্ধতা",
    "policy": "অন্যান্য বিষয়বস্তুর সীমাবদ্ধতা",
    "network": "সংযোগ সমস্যা",
    "server": "প্রদানকারীর সার্ভার অনুপলব্ধ",
    "rate": "অনেক বেশি অনুরোধ",
    "auth": "লগইন বা প্রবেশাধিকারের সমস্যা",
    "quota": "ব্যবহারের সীমা পূর্ণ"
  },
  "ca": {
    "title": "Recuperació de sessions",
    "errorHandling": "Gestió d'errors",
    "none": "No fer res",
    "review": "Reformula",
    "unknown": "Error desconegut",
    "updates": "Actualitzacions",
    "notify": "Avisa'm",
    "automatic": "Automàtic",
    "manual": "Manual",
    "current": "Al dia",
    "available": "Disponible",
    "restart": "Reinicia OpenCode i el seu servidor per carregar la nova versió.",
    "helpUpdate": "Avisa comprova diàriament; Automàtic instal·la actualitzacions estables verificades; Manual comprova a petició.",
    "previewOnly": "Només previsualització",
    "check": "Comprova",
    "installUpdate": "Actualitza",
    "unavailable": "No disponible",
    "unsaved": "Canvis sense desar",
    "noRelease": "No hi ha cap versió estable publicada",
    "reviewHelp": "Prepara un esborrany per a la revisió manual",
    "cyber": "Restricció de ciberseguretat",
    "policy": "Altra restricció de contingut",
    "network": "Problema de connexió",
    "server": "Servidor del proveïdor no disponible",
    "rate": "Massa sol·licituds",
    "auth": "Problema d'inici de sessió o accés",
    "quota": "Límit d'ús assolit"
  },
  "cs": {
    "title": "Obnovení relace",
    "errorHandling": "Zpracování chyb",
    "none": "Nedělat nic",
    "review": "Přeformulovat",
    "unknown": "Neznámá chyba",
    "updates": "Aktualizace",
    "notify": "Upozorňovat",
    "automatic": "Automaticky",
    "manual": "Ručně",
    "current": "Aktuální",
    "available": "Dostupné",
    "restart": "Restartujte OpenCode a jeho server, aby se načetla nová verze.",
    "helpUpdate": "Upozorňovat kontroluje denně; Automaticky instaluje ověřené stabilní aktualizace; Ručně kontroluje na vyžádání.",
    "previewOnly": "Pouze náhled",
    "check": "Zkontrolovat",
    "installUpdate": "Aktualizovat",
    "unavailable": "Nedostupné",
    "unsaved": "Neuložené změny",
    "noRelease": "Nebyla vydána stabilní verze",
    "reviewHelp": "Připravit návrh k ruční kontrole",
    "cyber": "Omezení kybernetické bezpečnosti",
    "policy": "Jiné omezení obsahu",
    "network": "Problém s připojením",
    "server": "Server poskytovatele je nedostupný",
    "rate": "Příliš mnoho požadavků",
    "auth": "Problém s přihlášením nebo přístupem",
    "quota": "Dosažen limit využití"
  },
  "dv": {
    "title": "ސެޝަން އަލުން ލިބުން",
    "errorHandling": "މައްސަލަ ހައްލުކުރުން",
    "none": "އެއްވެސް ކަމެއް ނުކުރޭ",
    "review": "އަލުން ލިޔުން",
    "unknown": "ނޭނގޭ މައްސަލަ",
    "updates": "އަޕްޑޭޓް",
    "notify": "އަންގާ",
    "automatic": "އޮޓޮމެޓިކް",
    "manual": "އަތުން",
    "current": "އަލަތްތަރު ވަރޝަން",
    "available": "ލިބެންހުރި",
    "restart": "އައު ވަރޝަން ލޯޑްކުރަން OpenCode އާއި ސަރވަރު އަލުން ފަށާ.",
    "helpUpdate": "އަންގާ މޯޑު ކޮންމެ ދުވަހަކު ޗެކްކުރޭ؛ އޮޓޮމެޓިކް ތަހުގީގުކުރި ވަރޝަން އިންސްޓޯލްކުރޭ؛ އަތުން ބޭނުންވީމާ ޗެކްކުރޭ.",
    "previewOnly": "ކުރިން ބެލުން އެކަނި",
    "check": "ޗެކްކުރޭ",
    "installUpdate": "އަޕްޑޭޓްކުރޭ",
    "unavailable": "ނުލިބޭ",
    "unsaved": "ސޭވް ނުކުރި ބަދަލުތައް",
    "noRelease": "ސާބިތު ވަރޝަނެއް ނެރެފައި ނެތް",
    "reviewHelp": "އަތުން ބެލުމަށް ޑްރާފްޓް ހަދާ",
    "cyber": "ސައިބަރ ސަލާމަތުގެ ހައްދު",
    "policy": "ކޮންޓެންޓުގެ އެހެން ހައްދު",
    "network": "ގުޅުމުގެ މައްސަލަ",
    "server": "ސާވަރު ނުލިބޭ",
    "rate": "އެދުންތައް މާގިނަ",
    "auth": "ލޮގިން ނުވަތަ އެކްސެސް މައްސަލަ",
    "quota": "ބޭނުންކުރުމުގެ ހައްދު ހަމަވެއްޖެ"
  },
  "dz": {
    "title": "ལཱ་ཡུན་སླར་གསོ།",
    "errorHandling": "འཛོལ་བ་བཅོས་སྒྲིག།",
    "none": "ག་ནི་ཡང་མ་འབད།",
    "review": "ཡང་བསྐྱར་བྲིས།",
    "unknown": "མ་ཤེས་པའི་འཛོལ་བ།",
    "updates": "དུས་མཐུན།",
    "notify": "བརྡ་སྤྲོད།",
    "automatic": "རང་བཞིན།",
    "manual": "ལག་ཐོག།",
    "current": "དུས་མཐུན་ཡོད།",
    "available": "ཐོབ་ཚུགས།",
    "restart": "ཐོན་རིམ་གསརཔ་མངོན་གསལ་འབད་ནིའི་དོན་ལུ་ OpenCode དང་སར་བར་ལོག་འགོ་བཙུགས།",
    "helpUpdate": "བརྡ་སྤྲོད་ཉིན་ལྟར་བརྟག་ཞིབ། རང་བཞིན་གྱིས་བརྟག་ཞིབ་འབད་མི་བརྟན་པའི་ཐོན་རིམ་བཙུགས། ལག་ཐོག་ལས་དགོཔ་ད་བརྟག་ཞིབ།",
    "previewOnly": "སྔོན་ལྟ་རྐྱངམ་ཅིག།",
    "check": "བརྟག་ཞིབ།",
    "installUpdate": "དུས་མཐུན།",
    "unavailable": "མི་ཐོབ།",
    "unsaved": "སྲུང་བཞག་མ་འབད་བའི་བསྒྱུར་བཅོས།",
    "noRelease": "བརྟན་ཏོག་ཏོག་ཐོན་རིམ་ད་ལྟོ་མ་བཏོན་པས།",
    "reviewHelp": "ལག་ཐོག་བསྐྱར་ཞིབ་དོན་ཟིན་བྲིས།",
    "cyber": "སྦྲེལ་མཐུད་ཉེན་སྲུང་ཚད།",
    "policy": "ནང་དོན་གཞན་གྱི་ཚད།",
    "network": "སྦྲེལ་མཐུད་དཀའ་ངལ།",
    "server": "སར་བར་མི་ཐོབ།",
    "rate": "ཞུ་བ་མང་དྲགས།",
    "auth": "ནང་འཛུལ་དཀའ་ངལ།",
    "quota": "ལག་ལེན་ཚད་ལུ་ལྷོད་ཡོད།"
  },
  "el": {
    "title": "Ανάκτηση συνεδρίας",
    "errorHandling": "Διαχείριση σφαλμάτων",
    "none": "Καμία ενέργεια",
    "review": "Αναδιατύπωση",
    "unknown": "Άγνωστο σφάλμα",
    "updates": "Ενημερώσεις",
    "notify": "Ειδοποίησέ με",
    "automatic": "Αυτόματα",
    "manual": "Χειροκίνητα",
    "current": "Ενημερωμένο",
    "available": "Διαθέσιμο",
    "restart": "Επανεκκινήστε το OpenCode και τον διακομιστή του για φόρτωση της νέας έκδοσης.",
    "helpUpdate": "Η ειδοποίηση ελέγχει καθημερινά· το αυτόματο εγκαθιστά επαληθευμένες σταθερές ενημερώσεις· το χειροκίνητο ελέγχει κατόπιν αιτήματος.",
    "previewOnly": "Μόνο προεπισκόπηση",
    "check": "Έλεγχος",
    "installUpdate": "Ενημέρωση",
    "unavailable": "Μη διαθέσιμο",
    "unsaved": "Μη αποθηκευμένες αλλαγές",
    "noRelease": "Δεν έχει δημοσιευτεί σταθερή έκδοση",
    "reviewHelp": "Προσχέδιο για χειροκίνητο έλεγχο",
    "cyber": "Περιορισμός κυβερνοασφάλειας",
    "policy": "Άλλος περιορισμός περιεχομένου",
    "network": "Πρόβλημα σύνδεσης",
    "server": "Ο διακομιστής του παρόχου δεν είναι διαθέσιμος",
    "rate": "Πάρα πολλά αιτήματα",
    "auth": "Πρόβλημα σύνδεσης λογαριασμού ή πρόσβασης",
    "quota": "Εξαντλήθηκε το όριο χρήσης"
  },
  "et": {
    "title": "Seansi taastamine",
    "errorHandling": "Vigade käsitlemine",
    "none": "Ära tee midagi",
    "review": "Sõnasta ümber",
    "unknown": "Tundmatu viga",
    "updates": "Värskendused",
    "notify": "Teavita mind",
    "automatic": "Automaatne",
    "manual": "Käsitsi",
    "current": "Ajakohane",
    "available": "Saadaval",
    "restart": "Uue versiooni laadimiseks taaskäivita OpenCode ja selle server.",
    "helpUpdate": "Teavitus kontrollib iga päev; automaatne paigaldab kontrollitud stabiilsed värskendused; käsitsi kontrollib nõudmisel.",
    "previewOnly": "Ainult eelvaade",
    "check": "Kontrolli",
    "installUpdate": "Värskenda",
    "unavailable": "Pole saadaval",
    "unsaved": "Salvestamata muudatused",
    "noRelease": "Stabiilset versiooni pole avaldatud",
    "reviewHelp": "Koosta mustand käsitsi ülevaatamiseks",
    "cyber": "Küberturvalisuse piirang",
    "policy": "Muu sisupiirang",
    "network": "Ühenduse probleem",
    "server": "Teenusepakkuja server pole saadaval",
    "rate": "Liiga palju päringuid",
    "auth": "Sisselogimis- või juurdepääsuprobleem",
    "quota": "Kasutuspiir saavutatud"
  },
  "fa": {
    "title": "بازیابی نشست",
    "errorHandling": "مدیریت خطاها",
    "none": "هیچ اقدامی نکن",
    "review": "بازنویسی",
    "unknown": "خطای ناشناخته",
    "updates": "به‌روزرسانی‌ها",
    "notify": "به من اطلاع بده",
    "automatic": "خودکار",
    "manual": "دستی",
    "current": "به‌روز",
    "available": "در دسترس",
    "restart": "برای بارگیری نسخه جدید، OpenCode و سرور آن را دوباره راه‌اندازی کنید.",
    "helpUpdate": "اطلاع‌رسانی روزانه بررسی می‌کند؛ خودکار نسخه‌های پایدار تأییدشده را نصب می‌کند؛ دستی بنا به درخواست بررسی می‌کند.",
    "previewOnly": "فقط پیش‌نمایش",
    "check": "بررسی",
    "installUpdate": "به‌روزرسانی",
    "unavailable": "در دسترس نیست",
    "unsaved": "تغییرات ذخیره‌نشده",
    "noRelease": "نسخهٔ پایدار منتشر نشده است",
    "reviewHelp": "تهیه پیش‌نویس برای بررسی دستی",
    "cyber": "محدودیت امنیت سایبری",
    "policy": "محدودیت دیگر محتوا",
    "network": "مشکل اتصال",
    "server": "سرور ارائه‌دهنده در دسترس نیست",
    "rate": "درخواست‌های بیش از حد",
    "auth": "مشکل ورود یا دسترسی",
    "quota": "سقف استفاده پر شده است"
  },
  "fo": {
    "title": "Endurheimtan av setu",
    "errorHandling": "Villuhandfaring",
    "none": "Ger einki",
    "review": "Orða av nýggjum",
    "unknown": "Ókend villa",
    "updates": "Dagføringar",
    "notify": "Gev mær boð",
    "automatic": "Sjálvvirkið",
    "manual": "Við hond",
    "current": "Dagført",
    "available": "Tøkt",
    "restart": "Byrja OpenCode og ambætaran av nýggjum fyri at løða nýggju útgávuna.",
    "helpUpdate": "Boð kanna dagliga; sjálvvirkið setur váttaðar støðugar dagføringar upp; við hond verður kannað eftir umbøn.",
    "previewOnly": "Bert forsýn",
    "check": "Kanna",
    "installUpdate": "Dagfør",
    "unavailable": "Ikki tøkt",
    "unsaved": "Ógoymdar broytingar",
    "noRelease": "Eingin støðug útgáva er givin út",
    "reviewHelp": "Ger uppskot til handliga gjøgnumgongd",
    "cyber": "KT-trygdaravmarking",
    "policy": "Onnur innihaldsavmarking",
    "network": "Sambandsvandi",
    "server": "Ambætarin hjá veitaranum er óvirkin",
    "rate": "Ov nógvar umbønir",
    "auth": "Trupulleiki við innritan ella atgongd",
    "quota": "Nýtslumark er rokkið"
  },
  "hr": {
    "title": "Oporavak sesije",
    "errorHandling": "Obrada pogrešaka",
    "none": "Ne čini ništa",
    "review": "Preformuliraj",
    "unknown": "Nepoznata pogreška",
    "updates": "Ažuriranja",
    "notify": "Obavijesti me",
    "automatic": "Automatski",
    "manual": "Ručno",
    "current": "Ažurno",
    "available": "Dostupno",
    "restart": "Ponovno pokrenite OpenCode i njegov poslužitelj za učitavanje nove verzije.",
    "helpUpdate": "Obavijesti provjerava dnevno; Automatski instalira provjerena stabilna ažuriranja; Ručno provjerava na zahtjev.",
    "previewOnly": "Samo pretpregled",
    "check": "Provjeri",
    "installUpdate": "Ažuriraj",
    "unavailable": "Nedostupno",
    "unsaved": "Nespremljene promjene",
    "noRelease": "Nema objavljene stabilne verzije",
    "reviewHelp": "Pripremi nacrt za ručni pregled",
    "cyber": "Ograničenje kibernetičke sigurnosti",
    "policy": "Drugo ograničenje sadržaja",
    "network": "Problem s vezom",
    "server": "Poslužitelj pružatelja nedostupan",
    "rate": "Previše zahtjeva",
    "auth": "Problem s prijavom ili pristupom",
    "quota": "Dosegnuto ograničenje korištenja"
  },
  "hu": {
    "title": "Munkamenet-helyreállítás",
    "errorHandling": "Hibakezelés",
    "none": "Ne tegyen semmit",
    "review": "Fogalmazd újra",
    "unknown": "Ismeretlen hiba",
    "updates": "Frissítések",
    "notify": "Értesítsen",
    "automatic": "Automatikus",
    "manual": "Kézi",
    "current": "Naprakész",
    "available": "Elérhető",
    "restart": "Az új verzió betöltéséhez indítsa újra az OpenCode-ot és a szerverét.",
    "helpUpdate": "Értesítés naponta ellenőriz; automatikus mód ellenőrzött stabil frissítéseket telepít; kézi mód kérésre ellenőriz.",
    "previewOnly": "Csak előnézet",
    "check": "Ellenőrzés",
    "installUpdate": "Frissítés",
    "unavailable": "Nem elérhető",
    "unsaved": "Nem mentett módosítások",
    "noRelease": "Nincs közzétett stabil verzió",
    "reviewHelp": "Vázlat készítése kézi ellenőrzésre",
    "cyber": "Kiberbiztonsági korlátozás",
    "policy": "Egyéb tartalmi korlátozás",
    "network": "Kapcsolati probléma",
    "server": "A szolgáltató szervere nem érhető el",
    "rate": "Túl sok kérés",
    "auth": "Bejelentkezési vagy hozzáférési probléma",
    "quota": "Használati korlát elérve"
  },
  "hy": {
    "title": "Աշխատաշրջանի վերականգնում",
    "errorHandling": "Սխալների մշակում",
    "none": "Ոչինչ չանել",
    "review": "Վերաձևակերպել",
    "unknown": "Անհայտ սխալ",
    "updates": "Թարմացումներ",
    "notify": "Տեղեկացնել",
    "automatic": "Ավտոմատ",
    "manual": "Ձեռքով",
    "current": "Թարմացված",
    "available": "Հասանելի",
    "restart": "Նոր տարբերակը բեռնելու համար վերագործարկեք OpenCode-ը և դրա սերվերը։",
    "helpUpdate": "Տեղեկացումը ստուգում է ամեն օր, ավտոմատը տեղադրում է ստուգված կայուն թարմացումներ, ձեռքովը ստուգում է ըստ պահանջի։",
    "previewOnly": "Միայն նախադիտում",
    "check": "Ստուգել",
    "installUpdate": "Թարմացնել",
    "unavailable": "Անհասանելի",
    "unsaved": "Չպահված փոփոխություններ",
    "noRelease": "Կայուն տարբերակ դեռ չի հրապարակվել",
    "reviewHelp": "Պատրաստել սևագիր ձեռքով ստուգման համար",
    "cyber": "Կիբերանվտանգության սահմանափակում",
    "policy": "Բովանդակության այլ սահմանափակում",
    "network": "Կապի խնդիր",
    "server": "Մատակարարի սերվերն անհասանելի է",
    "rate": "Չափազանց շատ հարցումներ",
    "auth": "Մուտքի կամ հասանելիության խնդիր",
    "quota": "Օգտագործման սահմանաչափը լրացել է"
  },
  "is": {
    "title": "Endurheimt lotu",
    "errorHandling": "Villumeðhöndlun",
    "none": "Gera ekkert",
    "review": "Endurorða",
    "unknown": "Óþekkt villa",
    "updates": "Uppfærslur",
    "notify": "Láta mig vita",
    "automatic": "Sjálfvirkt",
    "manual": "Handvirkt",
    "current": "Uppfært",
    "available": "Tiltækt",
    "restart": "Endurræstu OpenCode og þjóninn til að hlaða nýrri útgáfu.",
    "helpUpdate": "Tilkynningar athuga daglega; sjálfvirkt setur upp staðfestar stöðugar uppfærslur; handvirkt athugar eftir beiðni.",
    "previewOnly": "Aðeins forskoðun",
    "check": "Athuga",
    "installUpdate": "Uppfæra",
    "unavailable": "Ekki tiltækt",
    "unsaved": "Óvistaðar breytingar",
    "noRelease": "Engin stöðug útgáfa birt",
    "reviewHelp": "Útbúa drög til handvirkrar yfirferðar",
    "cyber": "Takmörkun vegna netöryggis",
    "policy": "Önnur efnistakmörkun",
    "network": "Tengingarvandamál",
    "server": "Netþjónn þjónustuveitanda ótiltækur",
    "rate": "Of margar beiðnir",
    "auth": "Innskráningar- eða aðgangsvandamál",
    "quota": "Notkunarmarki náð"
  },
  "ka": {
    "title": "სესიის აღდგენა",
    "errorHandling": "შეცდომების დამუშავება",
    "none": "არაფერი გააკეთო",
    "review": "ხელახლა ჩამოყალიბება",
    "unknown": "უცნობი შეცდომა",
    "updates": "განახლებები",
    "notify": "შემატყობინე",
    "automatic": "ავტომატურად",
    "manual": "ხელით",
    "current": "განახლებულია",
    "available": "ხელმისაწვდომია",
    "restart": "ახალი ვერსიის ჩასატვირთად გადატვირთეთ OpenCode და მისი სერვერი.",
    "helpUpdate": "შეტყობინება ყოველდღე ამოწმებს; ავტომატური აყენებს შემოწმებულ სტაბილურ განახლებებს; ხელით ამოწმებს მოთხოვნით.",
    "previewOnly": "მხოლოდ გადახედვა",
    "check": "შემოწმება",
    "installUpdate": "განახლება",
    "unavailable": "მიუწვდომელია",
    "unsaved": "შეუნახავი ცვლილებები",
    "noRelease": "სტაბილური ვერსია ჯერ არ გამოქვეყნებულა",
    "reviewHelp": "მონახაზის მომზადება ხელით შემოწმებისთვის",
    "cyber": "კიბერუსაფრთხოების შეზღუდვა",
    "policy": "შინაარსის სხვა შეზღუდვა",
    "network": "კავშირის პრობლემა",
    "server": "პროვაიდერის სერვერი მიუწვდომელია",
    "rate": "ზედმეტად ბევრი მოთხოვნა",
    "auth": "შესვლის ან წვდომის პრობლემა",
    "quota": "გამოყენების ლიმიტი ამოიწურა"
  },
  "km": {
    "title": "ស្ដារសម័យ",
    "errorHandling": "ការដោះស្រាយកំហុស",
    "none": "កុំធ្វើអ្វី",
    "review": "សរសេរឡើងវិញ",
    "unknown": "កំហុសមិនស្គាល់",
    "updates": "បច្ចុប្បន្នភាព",
    "notify": "ជូនដំណឹងខ្ញុំ",
    "automatic": "ស្វ័យប្រវត្តិ",
    "manual": "ដោយដៃ",
    "current": "ទាន់សម័យ",
    "available": "មាន",
    "restart": "ចាប់ផ្ដើម OpenCode និងម៉ាស៊ីនមេឡើងវិញ ដើម្បីផ្ទុកកំណែថ្មី។",
    "helpUpdate": "ជូនដំណឹងពិនិត្យរាល់ថ្ងៃ; ស្វ័យប្រវត្តិដំឡើងកំណែស្ថិរដែលបានផ្ទៀងផ្ទាត់; ដោយដៃពិនិត្យពេលស្នើ។",
    "previewOnly": "មើលជាមុនប៉ុណ្ណោះ",
    "check": "ពិនិត្យ",
    "installUpdate": "ធ្វើបច្ចុប្បន្នភាព",
    "unavailable": "មិនមាន",
    "unsaved": "ការផ្លាស់ប្តូរមិនទាន់រក្សាទុក",
    "noRelease": "មិនទាន់មានកំណែស្ថិរភាពដែលបានចេញផ្សាយ",
    "reviewHelp": "រៀបចំសេចក្ដីព្រាងសម្រាប់ពិនិត្យដោយដៃ",
    "cyber": "ការរឹតបន្តឹងសុវត្ថិភាពអ៊ីនធឺណិត",
    "policy": "ការរឹតបន្តឹងមាតិកាផ្សេងទៀត",
    "network": "បញ្ហាការតភ្ជាប់",
    "server": "ម៉ាស៊ីនមេអ្នកផ្តល់សេវាមិនអាចប្រើបាន",
    "rate": "សំណើច្រើនពេក",
    "auth": "បញ្ហាចូលប្រើ",
    "quota": "ដល់កម្រិតប្រើប្រាស់"
  },
  "lo": {
    "title": "ການກູ້ຄືນເຊດຊັນ",
    "errorHandling": "ການຈັດການຂໍ້ຜິດພາດ",
    "none": "ບໍ່ເຮັດຫຍັງ",
    "review": "ຂຽນໃໝ່",
    "unknown": "ຂໍ້ຜິດພາດບໍ່ຮູ້ຈັກ",
    "updates": "ອັບເດດ",
    "notify": "ແຈ້ງເຕືອນ",
    "automatic": "ອັດຕະໂນມັດ",
    "manual": "ດ້ວຍຕົນເອງ",
    "current": "ເປັນລຸ້ນຫຼ້າສຸດ",
    "available": "ມີໃຫ້ໃຊ້",
    "restart": "ເປີດ OpenCode ແລະເຊີບເວີໃໝ່ເພື່ອໂຫຼດລຸ້ນໃໝ່.",
    "helpUpdate": "ແຈ້ງເຕືອນກວດທຸກມື້; ອັດຕະໂນມັດຕິດຕັ້ງລຸ້ນສະຖຽນທີ່ກວດແລ້ວ; ດ້ວຍຕົນເອງກວດເມື່ອຮ້ອງຂໍ.",
    "previewOnly": "ເບິ່ງລ່ວງໜ້າເທົ່ານັ້ນ",
    "check": "ກວດ",
    "installUpdate": "ອັບເດດ",
    "unavailable": "ບໍ່ມີ",
    "unsaved": "ການປ່ຽນແປງທີ່ຍັງບໍ່ໄດ້ບັນທຶກ",
    "noRelease": "ຍັງບໍ່ມີລຸ້ນສະຖຽນທີ່ເຜີຍແຜ່",
    "reviewHelp": "ກຽມຮ່າງເພື່ອກວດສອບດ້ວຍມື",
    "cyber": "ຂໍ້ຈຳກັດດ້ານຄວາມປອດໄພໄຊເບີ",
    "policy": "ຂໍ້ຈຳກັດເນື້ອຫາອື່ນ",
    "network": "ບັນຫາການເຊື່ອມຕໍ່",
    "server": "ເຊີບເວີຜູ້ໃຫ້ບໍລິການບໍ່ພ້ອມ",
    "rate": "ຄຳຂໍຫຼາຍເກີນໄປ",
    "auth": "ບັນຫາການເຂົ້າໃຊ້",
    "quota": "ເຖິງຂີດຈຳກັດການໃຊ້"
  },
  "lt": {
    "title": "Seanso atkūrimas",
    "errorHandling": "Klaidų tvarkymas",
    "none": "Nieko nedaryti",
    "review": "Perfrazuoti",
    "unknown": "Nežinoma klaida",
    "updates": "Naujiniai",
    "notify": "Pranešti man",
    "automatic": "Automatiškai",
    "manual": "Rankiniu būdu",
    "current": "Atnaujinta",
    "available": "Pasiekiama",
    "restart": "Paleiskite OpenCode ir jo serverį iš naujo, kad būtų įkelta nauja versija.",
    "helpUpdate": "Pranešimai tikrina kasdien; automatinis režimas įdiegia patikrintus stabilius naujinius; rankinis tikrina pareikalavus.",
    "previewOnly": "Tik peržiūra",
    "check": "Tikrinti",
    "installUpdate": "Naujinti",
    "unavailable": "Nepasiekiama",
    "unsaved": "Neišsaugoti pakeitimai",
    "noRelease": "Stabili versija dar nepaskelbta",
    "reviewHelp": "Parengti juodraštį rankinei peržiūrai",
    "cyber": "Kibernetinio saugumo apribojimas",
    "policy": "Kitas turinio apribojimas",
    "network": "Ryšio problema",
    "server": "Teikėjo serveris nepasiekiamas",
    "rate": "Per daug užklausų",
    "auth": "Prisijungimo arba prieigos problema",
    "quota": "Pasiektas naudojimo limitas"
  },
  "lv": {
    "title": "Sesijas atkopšana",
    "errorHandling": "Kļūdu apstrāde",
    "none": "Neko nedarīt",
    "review": "Pārformulēt",
    "unknown": "Nezināma kļūda",
    "updates": "Atjauninājumi",
    "notify": "Paziņot man",
    "automatic": "Automātiski",
    "manual": "Manuāli",
    "current": "Atjaunināts",
    "available": "Pieejams",
    "restart": "Restartējiet OpenCode un tā serveri, lai ielādētu jauno versiju.",
    "helpUpdate": "Paziņošana pārbauda katru dienu; automātiski instalē pārbaudītus stabilus atjauninājumus; manuāli pārbauda pēc pieprasījuma.",
    "previewOnly": "Tikai priekšskatījums",
    "check": "Pārbaudīt",
    "installUpdate": "Atjaunināt",
    "unavailable": "Nav pieejams",
    "unsaved": "Nesaglabātas izmaiņas",
    "noRelease": "Nav publicēta stabila versija",
    "reviewHelp": "Sagatavot melnrakstu manuālai pārskatīšanai",
    "cyber": "Kiberdrošības ierobežojums",
    "policy": "Cits satura ierobežojums",
    "network": "Savienojuma problēma",
    "server": "Pakalpojuma sniedzēja serveris nav pieejams",
    "rate": "Pārāk daudz pieprasījumu",
    "auth": "Pieteikšanās vai piekļuves problēma",
    "quota": "Sasniegts lietošanas limits"
  },
  "mk": {
    "title": "Обнова на сесијата",
    "errorHandling": "Обработка на грешки",
    "none": "Не прави ништо",
    "review": "Преформулирај",
    "unknown": "Непозната грешка",
    "updates": "Ажурирања",
    "notify": "Извести ме",
    "automatic": "Автоматски",
    "manual": "Рачно",
    "current": "Ажурирано",
    "available": "Достапно",
    "restart": "Рестартирајте ги OpenCode и неговиот сервер за да се вчита новата верзија.",
    "helpUpdate": "Известувањето проверува секој ден; автоматски се инсталираат проверени стабилни ажурирања; рачно се проверува на барање.",
    "previewOnly": "Само преглед",
    "check": "Провери",
    "installUpdate": "Ажурирај",
    "unavailable": "Недостапно",
    "unsaved": "Незачувани промени",
    "noRelease": "Нема објавена стабилна верзија",
    "reviewHelp": "Подготви нацрт за рачна проверка",
    "cyber": "Ограничување за сајбер-безбедност",
    "policy": "Друго ограничување на содржината",
    "network": "Проблем со поврзувањето",
    "server": "Серверот на давателот е недостапен",
    "rate": "Премногу барања",
    "auth": "Проблем со најава или пристап",
    "quota": "Достигнат лимит за користење"
  },
  "mn": {
    "title": "Сесс сэргээх",
    "errorHandling": "Алдаа боловсруулах",
    "none": "Юу ч хийхгүй",
    "review": "Дахин найруулах",
    "unknown": "Тодорхойгүй алдаа",
    "updates": "Шинэчлэлтүүд",
    "notify": "Мэдэгдэл авах",
    "automatic": "Автомат",
    "manual": "Гараар",
    "current": "Шинэчлэгдсэн",
    "available": "Боломжтой",
    "restart": "Шинэ хувилбарыг ачаалахын тулд OpenCode болон серверийг дахин эхлүүлнэ үү.",
    "helpUpdate": "Мэдэгдэл өдөр бүр шалгана; автомат баталгаажсан тогтвортой шинэчлэлтийг суулгана; гараар хүсэлтээр шалгана.",
    "previewOnly": "Зөвхөн урьдчилан харах",
    "check": "Шалгах",
    "installUpdate": "Шинэчлэх",
    "unavailable": "Боломжгүй",
    "unsaved": "Хадгалаагүй өөрчлөлтүүд",
    "noRelease": "Тогтвортой хувилбар нийтлэгдээгүй",
    "reviewHelp": "Гараар хянах ноорог бэлтгэх",
    "cyber": "Кибер аюулгүй байдлын хязгаарлалт",
    "policy": "Агуулгын бусад хязгаарлалт",
    "network": "Холболтын асуудал",
    "server": "Үйлчилгээ үзүүлэгчийн сервер ажиллахгүй байна",
    "rate": "Хэт олон хүсэлт",
    "auth": "Нэвтрэх эсвэл хандах асуудал",
    "quota": "Ашиглалтын хязгаарт хүрсэн"
  },
  "ms": {
    "title": "Pemulihan sesi",
    "errorHandling": "Pengendalian ralat",
    "none": "Jangan buat apa-apa",
    "review": "Ungkapkan semula",
    "unknown": "Ralat tidak diketahui",
    "updates": "Kemas kini",
    "notify": "Maklumkan saya",
    "automatic": "Automatik",
    "manual": "Manual",
    "current": "Terkini",
    "available": "Tersedia",
    "restart": "Mulakan semula OpenCode dan pelayannya untuk memuatkan versi baharu.",
    "helpUpdate": "Maklumkan menyemak setiap hari; Automatik memasang kemas kini stabil yang disahkan; Manual menyemak atas permintaan.",
    "previewOnly": "Pratonton sahaja",
    "check": "Semak",
    "installUpdate": "Kemas kini",
    "unavailable": "Tidak tersedia",
    "unsaved": "Perubahan belum disimpan",
    "noRelease": "Tiada keluaran stabil diterbitkan",
    "reviewHelp": "Sediakan draf untuk semakan manual",
    "cyber": "Sekatan keselamatan siber",
    "policy": "Sekatan kandungan lain",
    "network": "Masalah sambungan",
    "server": "Pelayan penyedia tidak tersedia",
    "rate": "Terlalu banyak permintaan",
    "auth": "Masalah log masuk atau akses",
    "quota": "Had penggunaan dicapai"
  },
  "my": {
    "title": "ဆက်ရှင် ပြန်လည်ရယူခြင်း",
    "errorHandling": "အမှားကိုင်တွယ်ခြင်း",
    "none": "ဘာမှမလုပ်ပါ",
    "review": "ပြန်လည်ရေးသားပါ",
    "unknown": "အမည်မသိ အမှား",
    "updates": "အပ်ဒိတ်များ",
    "notify": "အသိပေးရန်",
    "automatic": "အလိုအလျောက်",
    "manual": "ကိုယ်တိုင်",
    "current": "နောက်ဆုံးဗားရှင်းဖြစ်သည်",
    "available": "ရရှိနိုင်သည်",
    "restart": "ဗားရှင်းအသစ်ကို ဖွင့်ရန် OpenCode နှင့် ဆာဗာကို ပြန်စပါ။",
    "helpUpdate": "အသိပေးမှုသည် နေ့စဉ် စစ်ဆေးသည်။ အလိုအလျောက်က အတည်ပြုထားသော တည်ငြိမ်အပ်ဒိတ်ကို တင်သည်။ ကိုယ်တိုင်က တောင်းဆိုသည့်အခါ စစ်ဆေးသည်။",
    "previewOnly": "အစမ်းကြည့်ရုံသာ",
    "check": "စစ်ဆေးရန်",
    "installUpdate": "အပ်ဒိတ်လုပ်ရန်",
    "unavailable": "မရရှိနိုင်",
    "unsaved": "မသိမ်းရသေးသော အပြောင်းအလဲများ",
    "noRelease": "တည်ငြိမ်သော ဗားရှင်း မထုတ်ပြန်ရသေးပါ",
    "reviewHelp": "လက်ဖြင့် စစ်ဆေးရန် မူကြမ်းပြင်ဆင်ပါ",
    "cyber": "ဆိုက်ဘာလုံခြုံရေး ကန့်သတ်ချက်",
    "policy": "အခြား အကြောင်းအရာ ကန့်သတ်ချက်",
    "network": "ချိတ်ဆက်မှု ပြဿနာ",
    "server": "ဝန်ဆောင်မှုပေးသူ၏ ဆာဗာ မရရှိနိုင်",
    "rate": "တောင်းဆိုမှု များလွန်းသည်",
    "auth": "အကောင့်ဝင်ခြင်း သို့မဟုတ် ဝင်ရောက်ခွင့် ပြဿနာ",
    "quota": "အသုံးပြုမှု ကန့်သတ်ချက် ပြည့်သွားသည်"
  },
  "ne": {
    "title": "सत्र पुनर्प्राप्ति",
    "errorHandling": "त्रुटि व्यवस्थापन",
    "none": "केही नगर्नुहोस्",
    "review": "पुनर्लेखन गर्नुहोस्",
    "unknown": "अज्ञात त्रुटि",
    "updates": "अद्यावधिकहरू",
    "notify": "मलाई सूचित गर्नुहोस्",
    "automatic": "स्वचालित",
    "manual": "म्यानुअल",
    "current": "अद्यावधिक छ",
    "available": "उपलब्ध",
    "restart": "नयाँ संस्करण लोड गर्न OpenCode र यसको सर्भर पुनः सुरु गर्नुहोस्।",
    "helpUpdate": "सूचना दैनिक जाँच्छ; स्वचालितले प्रमाणित स्थिर अद्यावधिक स्थापना गर्छ; म्यानुअलले अनुरोधमा जाँच्छ।",
    "previewOnly": "पूर्वावलोकन मात्र",
    "check": "जाँच्नुहोस्",
    "installUpdate": "अद्यावधिक गर्नुहोस्",
    "unavailable": "अनुपलब्ध",
    "unsaved": "नसुरक्षित परिवर्तनहरू",
    "noRelease": "स्थिर संस्करण प्रकाशित भएको छैन",
    "reviewHelp": "म्यानुअल समीक्षाका लागि मस्यौदा तयार गर्नुहोस्",
    "cyber": "साइबर सुरक्षा प्रतिबन्ध",
    "policy": "अन्य सामग्री प्रतिबन्ध",
    "network": "जडान समस्या",
    "server": "प्रदायकको सर्भर उपलब्ध छैन",
    "rate": "धेरै अनुरोधहरू",
    "auth": "लगइन वा पहुँच समस्या",
    "quota": "प्रयोग सीमा पूरा भयो"
  },
  "ro": {
    "title": "Recuperarea sesiunii",
    "errorHandling": "Gestionarea erorilor",
    "none": "Nu face nimic",
    "review": "Reformulează",
    "unknown": "Eroare necunoscută",
    "updates": "Actualizări",
    "notify": "Notifică-mă",
    "automatic": "Automat",
    "manual": "Manual",
    "current": "La zi",
    "available": "Disponibil",
    "restart": "Reporniți OpenCode și serverul său pentru a încărca noua versiune.",
    "helpUpdate": "Notifică verifică zilnic; Automat instalează actualizări stabile verificate; Manual verifică la cerere.",
    "previewOnly": "Doar previzualizare",
    "check": "Verifică",
    "installUpdate": "Actualizează",
    "unavailable": "Indisponibil",
    "unsaved": "Modificări nesalvate",
    "noRelease": "Nicio versiune stabilă publicată",
    "reviewHelp": "Pregătește o schiță pentru verificare manuală",
    "cyber": "Restricție de securitate cibernetică",
    "policy": "Altă restricție de conținut",
    "network": "Problemă de conexiune",
    "server": "Serverul furnizorului este indisponibil",
    "rate": "Prea multe solicitări",
    "auth": "Problemă de autentificare sau acces",
    "quota": "Limită de utilizare atinsă"
  },
  "si": {
    "title": "සැසි ප්‍රතිසාධනය",
    "errorHandling": "දෝෂ කළමනාකරණය",
    "none": "කිසිවක් නොකරන්න",
    "review": "නැවත ලියන්න",
    "unknown": "නොදන්නා දෝෂය",
    "updates": "යාවත්කාලීන",
    "notify": "මට දැනුම් දෙන්න",
    "automatic": "ස්වයංක්‍රීය",
    "manual": "අතින්",
    "current": "යාවත්කාලීනයි",
    "available": "ලබා ගත හැක",
    "restart": "නව අනුවාදය පූරණය කිරීමට OpenCode සහ එහි සේවාදායකය නැවත අරඹන්න.",
    "helpUpdate": "දැනුම්දීම දිනපතා පරීක්ෂා කරයි; ස්වයංක්‍රීයව තහවුරු කළ ස්ථාවර යාවත්කාලීන ස්ථාපනය කරයි; අතින් ඉල්ලීම මත පරීක්ෂා කරයි.",
    "previewOnly": "පෙරදසුන පමණි",
    "check": "පරීක්ෂා කරන්න",
    "installUpdate": "යාවත්කාලීන කරන්න",
    "unavailable": "ලබා ගත නොහැක",
    "unsaved": "සුරැකී නැති වෙනස්කම්",
    "noRelease": "ස්ථාවර අනුවාදයක් තවම නිකුත් කර නැත",
    "reviewHelp": "අතින් සමාලෝචනය සඳහා කෙටුම්පතක් සකසන්න",
    "cyber": "සයිබර් ආරක්ෂණ සීමාව",
    "policy": "වෙනත් අන්තර්ගත සීමාව",
    "network": "සම්බන්ධතා ගැටලුව",
    "server": "සපයන්නාගේ සේවාදායකය නොමැත",
    "rate": "ඉල්ලීම් වැඩියි",
    "auth": "පිවිසුම් හෝ ප්‍රවේශ ගැටලුව",
    "quota": "භාවිත සීමාවට ළඟා වී ඇත"
  },
  "sk": {
    "title": "Obnovenie relácie",
    "errorHandling": "Spracovanie chýb",
    "none": "Nerobiť nič",
    "review": "Preformulovať",
    "unknown": "Neznáma chyba",
    "updates": "Aktualizácie",
    "notify": "Upozorniť ma",
    "automatic": "Automaticky",
    "manual": "Ručne",
    "current": "Aktuálne",
    "available": "Dostupné",
    "restart": "Reštartujte OpenCode a jeho server, aby sa načítala nová verzia.",
    "helpUpdate": "Upozornenie kontroluje denne; Automaticky inštaluje overené stabilné aktualizácie; Ručne kontroluje na požiadanie.",
    "previewOnly": "Iba náhľad",
    "check": "Skontrolovať",
    "installUpdate": "Aktualizovať",
    "unavailable": "Nedostupné",
    "unsaved": "Neuložené zmeny",
    "noRelease": "Nebola vydaná stabilná verzia",
    "reviewHelp": "Pripraviť návrh na ručnú kontrolu",
    "cyber": "Obmedzenie kybernetickej bezpečnosti",
    "policy": "Iné obmedzenie obsahu",
    "network": "Problém s pripojením",
    "server": "Server poskytovateľa je nedostupný",
    "rate": "Príliš veľa požiadaviek",
    "auth": "Problém s prihlásením alebo prístupom",
    "quota": "Dosiahnutý limit využitia"
  },
  "sl": {
    "title": "Obnovitev seje",
    "errorHandling": "Obravnava napak",
    "none": "Ne naredi ničesar",
    "review": "Preoblikuj",
    "unknown": "Neznana napaka",
    "updates": "Posodobitve",
    "notify": "Obvesti me",
    "automatic": "Samodejno",
    "manual": "Ročno",
    "current": "Posodobljeno",
    "available": "Na voljo",
    "restart": "Znova zaženite OpenCode in njegov strežnik za nalaganje nove različice.",
    "helpUpdate": "Obvestila preverjajo dnevno; samodejno namesti preverjene stabilne posodobitve; ročno preveri na zahtevo.",
    "previewOnly": "Samo predogled",
    "check": "Preveri",
    "installUpdate": "Posodobi",
    "unavailable": "Ni na voljo",
    "unsaved": "Neshranjene spremembe",
    "noRelease": "Ni objavljene stabilne različice",
    "reviewHelp": "Pripravi osnutek za ročni pregled",
    "cyber": "Omejitev kibernetske varnosti",
    "policy": "Druga omejitev vsebine",
    "network": "Težava s povezavo",
    "server": "Strežnik ponudnika ni na voljo",
    "rate": "Preveč zahtev",
    "auth": "Težava s prijavo ali dostopom",
    "quota": "Dosežena meja uporabe"
  },
  "sq": {
    "title": "Rikuperimi i sesionit",
    "errorHandling": "Trajtimi i gabimeve",
    "none": "Mos bëj asgjë",
    "review": "Riformulo",
    "unknown": "Gabim i panjohur",
    "updates": "Përditësime",
    "notify": "Më njofto",
    "automatic": "Automatik",
    "manual": "Manual",
    "current": "I përditësuar",
    "available": "I disponueshëm",
    "restart": "Rinisni OpenCode dhe serverin e tij për të ngarkuar versionin e ri.",
    "helpUpdate": "Njoftimi kontrollon çdo ditë; Automatik instalon përditësime të qëndrueshme të verifikuara; Manual kontrollon me kërkesë.",
    "previewOnly": "Vetëm parapamje",
    "check": "Kontrollo",
    "installUpdate": "Përditëso",
    "unavailable": "Nuk disponohet",
    "unsaved": "Ndryshime të paruajtura",
    "noRelease": "Nuk ka version të qëndrueshëm të publikuar",
    "reviewHelp": "Përgatit një draft për shqyrtim manual",
    "cyber": "Kufizim i sigurisë kibernetike",
    "policy": "Kufizim tjetër i përmbajtjes",
    "network": "Problem lidhjeje",
    "server": "Serveri i ofruesit nuk është i disponueshëm",
    "rate": "Shumë kërkesa",
    "auth": "Problem me hyrjen ose qasjen",
    "quota": "Është arritur kufiri i përdorimit"
  },
  "sr": {
    "title": "Опоравак сесије",
    "errorHandling": "Обрада грешака",
    "none": "Не ради ништа",
    "review": "Преформулиши",
    "unknown": "Непозната грешка",
    "updates": "Ажурирања",
    "notify": "Обавести ме",
    "automatic": "Аутоматски",
    "manual": "Ручно",
    "current": "Ажурно",
    "available": "Доступно",
    "restart": "Поново покрените OpenCode и његов сервер да бисте учитали нову верзију.",
    "helpUpdate": "Обавести проверава дневно; Аутоматски инсталира проверене стабилне исправке; Ручно проверава на захтев.",
    "previewOnly": "Само преглед",
    "check": "Провери",
    "installUpdate": "Ажурирај",
    "unavailable": "Недоступно",
    "unsaved": "Несачуване измене",
    "noRelease": "Нема објављене стабилне верзије",
    "reviewHelp": "Припреми нацрт за ручни преглед",
    "cyber": "Ограничење сајбер безбедности",
    "policy": "Друго ограничење садржаја",
    "network": "Проблем са везом",
    "server": "Сервер добављача је недоступан",
    "rate": "Превише захтева",
    "auth": "Проблем са пријавом или приступом",
    "quota": "Достигнут лимит коришћења"
  },
  "tg": {
    "title": "Барқарорсозии ҷаласа",
    "errorHandling": "Коркарди хатоҳо",
    "none": "Ҳеҷ кор накунед",
    "review": "Аз нав баён кунед",
    "unknown": "Хатои номаълум",
    "updates": "Навсозиҳо",
    "notify": "Ба ман хабар диҳед",
    "automatic": "Худкор",
    "manual": "Дастӣ",
    "current": "Навтарин",
    "available": "Дастрас",
    "restart": "Барои бор кардани версияи нав OpenCode ва сервери онро аз нав оғоз кунед.",
    "helpUpdate": "Огоҳӣ ҳар рӯз месанҷад; Худкор навсозиҳои устувори тасдиқшударо насб мекунад; Дастӣ бо дархост месанҷад.",
    "previewOnly": "Танҳо пешнамоиш",
    "check": "Санҷед",
    "installUpdate": "Навсозӣ",
    "unavailable": "Дастнорас",
    "unsaved": "Тағйироти захиранашуда",
    "noRelease": "Версияи устувор ҳанӯз нашр нашудааст",
    "reviewHelp": "Лоиҳа барои баррасии дастӣ омода кунед",
    "cyber": "Маҳдудияти амнияти киберӣ",
    "policy": "Маҳдудияти дигари муҳтаво",
    "network": "Мушкили пайвастшавӣ",
    "server": "Сервери таъминкунанда дастнорас аст",
    "rate": "Дархостҳои аз ҳад зиёд",
    "auth": "Мушкили воридшавӣ ё дастрасӣ",
    "quota": "Ҳадди истифода ба охир расид"
  },
  "tk": {
    "title": "Sessiýany dikeltmek",
    "errorHandling": "Ýalňyşlary dolandyrmak",
    "none": "Hiç zat etme",
    "review": "Gaýtadan aňlat",
    "unknown": "Näbelli ýalňyş",
    "updates": "Täzelenmeler",
    "notify": "Maňa habar ber",
    "automatic": "Awtomatik",
    "manual": "El bilen",
    "current": "Täze",
    "available": "Elýeterli",
    "restart": "Täze wersiýany ýüklemek üçin OpenCode we serwerini täzeden işlediň.",
    "helpUpdate": "Habar ber gündelik barlaýar; awtomatik tassyklanan durnukly täzelenmeleri gurýar; el bilen isleg boýunça barlaýar.",
    "previewOnly": "Diňe öňünden görmek",
    "check": "Barla",
    "installUpdate": "Täzele",
    "unavailable": "Elýeterli däl",
    "unsaved": "Saklanmadyk üýtgeşmeler",
    "noRelease": "Durnukly wersiýa çap edilmedi",
    "reviewHelp": "El bilen barlamak üçin taslama taýýarla",
    "cyber": "Kiberhowpsuzlyk çäklendirmesi",
    "policy": "Başga mazmun çäklendirmesi",
    "network": "Baglanyşyk meselesi",
    "server": "Üpjün edijiniň serweri elýeterli däl",
    "rate": "Haýyşlar örän köp",
    "auth": "Giriş ýa-da elýeterlilik meselesi",
    "quota": "Ulanyş çägine ýetildi"
  },
  "uz": {
    "title": "Seansni tiklash",
    "errorHandling": "Xatolarni boshqarish",
    "none": "Hech narsa qilmang",
    "review": "Qayta ifodalash",
    "unknown": "Noma’lum xato",
    "updates": "Yangilanishlar",
    "notify": "Menga xabar ber",
    "automatic": "Avtomatik",
    "manual": "Qoʻlda",
    "current": "Yangilangan",
    "available": "Mavjud",
    "restart": "Yangi versiyani yuklash uchun OpenCode va uning serverini qayta ishga tushiring.",
    "helpUpdate": "Xabar berish har kuni tekshiradi; avtomatik tekshirilgan barqaror yangilanishlarni oʻrnatadi; qoʻlda soʻrov boʻyicha tekshiradi.",
    "previewOnly": "Faqat oldindan koʻrish",
    "check": "Tekshirish",
    "installUpdate": "Yangilash",
    "unavailable": "Mavjud emas",
    "unsaved": "Saqlanmagan oʻzgarishlar",
    "noRelease": "Barqaror versiya hali eʼlon qilinmagan",
    "reviewHelp": "Qo‘lda ko‘rib chiqish uchun qoralama tayyorlang",
    "cyber": "Kiberxavfsizlik cheklovi",
    "policy": "Boshqa kontent cheklovi",
    "network": "Ulanish muammosi",
    "server": "Provayder serveri mavjud emas",
    "rate": "Juda ko‘p so‘rov",
    "auth": "Kirish yoki ruxsat muammosi",
    "quota": "Foydalanish limiti tugadi"
  }
};

// Copyright (c) 2026 ItanBlackwell
// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, see https://mozilla.org/MPL/2.0/.
// Adapted from Temp Sanitize (MIT): see LICENSE-Temp-Sanitize.txt.
// Only the Desktop main process calls this factory.
function createDesktopUpdater(current) {
  const fs=require('node:fs'), path=require('node:path'), os=require('node:os');
  const {execFile}=require('node:child_process'), {randomUUID}=require('node:crypto');
// Desktop main process only. The renderer receives status, not paths or payloads.

const RELEASES = "https://api.github.com/repos/ItanBlackwell/opencode-session-recovery/releases";
const API = RELEASES + "/latest";
const REPO = "https://github.com/ItanBlackwell/opencode-session-recovery/releases/download/";
const modes = ["notify", "auto", "manual"];
const DAY = 86400000;
const version = (value) => typeof value === "string" && /^(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})$/.test(value);
function newer(a,b) {
  if(!version(a)||!version(b))return false;
  const x=a.split(".").map(Number),y=b.split(".").map(Number);
  for(let i=0;i<3;i++)if(x[i]!==y[i])return x[i]>y[i];
  return false;
}
function selectRelease(data,current) {
  if(data?.draft!==false||data.prerelease!==false||typeof data.tag_name!=="string"||!data.tag_name.startsWith("v"))return null;
  const next=data.tag_name.slice(1);
  if(!newer(next,current))return null;
  const assets=Array.isArray(data.assets)?data.assets:[];
  for(const name of ["Session-Recovery-Portable-"+next+".zip","SHA256SUMS.txt"]){
    const found=assets.filter(a=>a?.name===name&&a.state==="uploaded"&&a.browser_download_url===REPO+"v"+next+"/"+name);
    if(found.length!==1||!Number.isSafeInteger(found[0].size)||found[0].size<1||found[0].size>100*1024*1024)throw new Error("Missing or invalid release assets");
  }
  return next;
}
// A public repository with no published releases returns 404 from /latest.
// Confirm the repository's release collection is reachable before treating that as normal.
function updateError(code){return Object.assign(new Error(code),{updateCode:code});}
async function releaseResponse(url,fetcher){
  try{return await fetcher(url,{redirect:"error",credentials:"omit",signal:AbortSignal.timeout(20000),headers:{"User-Agent":"Session-Recovery-Updater","Accept":"application/vnd.github+json"}});}
  catch(error){throw updateError(error?.name==="TimeoutError"||error?.name==="AbortError"?"TIMEOUT":"NETWORK");}
}
async function releaseJson(response){
  let raw;
  try{raw=await response.text();}catch{throw updateError("NETWORK");}
  if(raw.length>1024*1024)throw updateError("INVALID_RESPONSE");
  try{return JSON.parse(raw);}catch{throw updateError("INVALID_RESPONSE");}
}
async function checkRelease(current,fetcher=fetch){
  const response=await releaseResponse(API,fetcher);
  if(response.status===404){
    const listing=await releaseResponse(RELEASES+"?per_page=1",fetcher);
    if(!listing.ok)throw updateError("HTTP "+listing.status);
    if(!Array.isArray(await releaseJson(listing)))throw updateError("INVALID_RESPONSE");
    return {state:"noRelease",version:null};
  }
  if(!response.ok)throw updateError("HTTP "+response.status);
  const data=await releaseJson(response);
  if(!data||typeof data!=="object"||data.draft!==false||data.prerelease!==false||typeof data.tag_name!=="string"||!data.tag_name.startsWith("v")||!version(data.tag_name.slice(1)))throw updateError("INVALID_RELEASE");
  let next;
  try{next=selectRelease(data,current);}catch{throw updateError("INVALID_ASSETS");}
  return {state:next?"available":"current",version:next};
}
function assertSafe(target){
  let cursor=path.resolve(target);
  while(true){
    try{if(fs.lstatSync(cursor).isSymbolicLink())throw new Error("Redirected path");}
    catch(e){if(e.code!=="ENOENT")throw e;}
    const parent=path.dirname(cursor);if(parent===cursor)break;cursor=parent;
  }
}
// Reclaim only our abandoned atomic update-mode writes with a dead owner PID.
function pruneUpdaterTemps(settings){
  const directory=path.dirname(settings);
  assertSafe(directory);
  let entries;
  try{entries=fs.readdirSync(directory,{withFileTypes:true});}catch(error){if(error.code==="ENOENT")return;throw error;}
  for(const entry of entries){
    const match=/^update-mode\.json\.(\d+)\.[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}\.tmp$/.exec(entry.name);
    if(!match||!entry.isFile()||entry.isSymbolicLink())continue;
    const pid=Number(match[1]);
    if(!Number.isSafeInteger(pid)||pid<=0||pid>2147483647)continue;
    try{process.kill(pid,0);continue;}catch(error){if(error.code!=="ESRCH")continue;}
    const target=path.join(directory,entry.name);
    try{assertSafe(target);if(fs.lstatSync(target).isFile())fs.unlinkSync(target);}catch{}
  }
}
function createUpdater(current) {
  let mode="notify",state="unavailable",next=null,checkedAt=0,busy=null,timer,stopped=false,errorCode=null;
  let root,folder,manifest,script,settings;
  const status=()=>({mode,state,version:next,checkedAt,errorCode});
  function installed(){
    assertSafe(manifest);
    const p=JSON.parse(fs.readFileSync(manifest,"utf8"));
    if(p.name!=="opencode-session-recovery"||!version(p.version))throw new Error("Invalid installed package");
    return p.version;
  }
  try{
    if(process.platform!=="win32"||!version(current))throw new Error("Unsupported platform");
    const configured=process.env.OPENCODE_CONFIG_DIR;
    if(configured&&!path.isAbsolute(configured))throw new Error("Invalid config directory");
    root=configured||path.join(process.env.XDG_CONFIG_HOME||path.join(os.homedir(),".config"),"opencode");
    folder=path.join(root,"plugins","opencode-session-recovery");
    manifest=path.join(folder,"package.json");
    script=path.join(folder,"installer","Update.ps1");
    settings=path.join(root,"session-recovery","update-mode.json");
    assertSafe(script);assertSafe(path.join(folder,"installer","Common.ps1"));assertSafe(settings);
    if(!fs.lstatSync(script).isFile()||!fs.lstatSync(path.join(folder,"installer","Common.ps1")).isFile())throw new Error("Portable installer required");
    try{pruneUpdaterTemps(settings);}catch{}
    const v=installed();
    if(v!==current){next=v;state="restart";}
    else{
      try{const saved=JSON.parse(fs.readFileSync(settings,"utf8"));if(modes.includes(saved.mode))mode=saved.mode;}catch(e){if(e.code!=="ENOENT")throw e;}
      state="idle";
    }
  }catch{state="unavailable";errorCode="INSTALL_LOCATION";}
  function run(task){
    if(stopped||state==="unavailable"||state==="restart")return Promise.resolve(status());
    if(busy)return busy.then(status);
    errorCode=null;
    busy=Promise.resolve().then(task).catch(error=>{errorCode=error?.updateCode??(state==="installing"?"INSTALL_FAILED":"UPDATE_FAILED");state="error";}).finally(()=>{busy=null;});
    return busy.then(status);
  }
  async function install(){
    if(!next||!newer(next,current)||stopped)return;
    if(installed()!==current)throw new Error("Installed version changed");
    state="installing";
    const system=process.env.SystemRoot;
    if(!system||!path.isAbsolute(system))throw new Error("Missing system root");
    assertSafe(script);
    // Invoke the already installed, trusted script, never a script from the ZIP.
    await new Promise((resolve,reject)=>execFile(
      path.join(system,"System32","WindowsPowerShell","v1.0","powershell.exe"),
      ["-NoProfile","-NonInteractive","-ExecutionPolicy","Bypass","-File",script,"-NonInteractive","-ExpectedVersion",next],
      {windowsHide:true,timeout:180000,maxBuffer:256*1024,env:{...process.env,OPENCODE_CONFIG_DIR:root}},
      (error)=>error?reject(error):resolve()
    ));
    if(installed()!==next)throw new Error("Update did not commit");
    state="restart";
  }
  function check(force=false){
    if(!force&&(mode==="manual"||Date.now()-checkedAt<DAY))return Promise.resolve(status());
    return run(async()=>{
      if(installed()!==current){next=installed();state="restart";return;}
      state="checking";next=null;
      try{
        const result=await checkRelease(current);
        next=result.version;state=result.state;
        if(next&&mode==="auto")await install();
      }finally{checkedAt=Date.now();}
    });
  }
  function setMode(value){
    if(!modes.includes(value)||busy||stopped||["unavailable","restart"].includes(state))return Promise.resolve(status());
    try{
      assertSafe(settings);
      fs.mkdirSync(path.dirname(settings),{recursive:true});
      try{pruneUpdaterTemps(settings);}catch{}
      const tmp=settings+"."+process.pid+"."+randomUUID()+".tmp";
      try{fs.writeFileSync(tmp,JSON.stringify({mode:value}),{flag:"wx",mode:0o600});fs.renameSync(tmp,settings);}
      finally{if(fs.existsSync(tmp))fs.unlinkSync(tmp);}
      mode=value;
    }catch{state="error";errorCode="SETTINGS_WRITE";return Promise.resolve(status());}
    if(mode==="auto"&&next)return run(install);
    if(mode!=="manual"&&!checkedAt)return check();
    return Promise.resolve(status());
  }
  return {status,check:()=>check(true),install:()=>run(install),setMode,
    start(){if(stopped||timer||["unavailable","restart"].includes(state))return;void check();timer=setInterval(()=>void check(),DAY);timer.unref?.();},
    stop(){stopped=true;clearInterval(timer);timer=null;}};
}

  return createUpdater(current);
}

// Copyright (c) 2026 ItanBlackwell
// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, see https://mozilla.org/MPL/2.0/.
const {Plugin,SettingsPage,Ipc,Command}=require('@opencode/plugin/gui');
const {Schema}=require('effect');
const {createSignal,createMemo,createEffect,createComponent,onMount,onCleanup,Show}=require('solid-js');
const metadata={"version":"0.1.3","copyright":"© 2026 ItanBlackwell"};
const REPO='https://github.com/ItanBlackwell/opencode-session-recovery';
const UpdateStatus=Schema.Struct({mode:Schema.String,state:Schema.String,version:Schema.NullOr(Schema.String),checkedAt:Schema.Number,errorCode:Schema.NullOr(Schema.String)});
const Updates=Ipc.define({id:ID+'.updates.v1',state:UpdateStatus,methods:{
  get:{output:UpdateStatus},check:{output:UpdateStatus},install:{output:UpdateStatus},
  setMode:{input:Schema.Struct({mode:Schema.String}),output:UpdateStatus}
}});
const issueCodes={
  cyber:'cyber_policy',
  policy:'content_policy_violation · content_filter',
  network:'ECONNRESET · ETIMEDOUT · EAI_AGAIN',
  server:'HTTP 5xx',
  rate:'HTTP 429 · rate_limit_exceeded',
  auth:'HTTP 401 / 403 · invalid_api_key',
  quota:'insufficient_quota · quota_exceeded'
};
exports.default=Plugin.define({
  i18n,
  main(ctx){
    const updater=createDesktopUpdater(metadata.version);
    ctx.provide(Updates,{state:updater.status,get:updater.status,check:updater.check,install:updater.install,setMode:({mode})=>updater.setMode(mode)});
    updater.start();
    return ()=>updater.stop();
  },
  setup(ctx){
    if(ctx.options?.enabled===false)return;
    const ui=ctx.ui, t=key=>ctx.t(key);
    const title=key=>t(key);
    const {Rpc}=require('@opencode/plugin/rpc');
    const Settings=settingsSchema(Rpc);
    const client=()=>ctx.client.rpc(Settings);
    const unique=deduper();
    // Always consult saved settings. Unavailable RPC means no notification.
    createEffect(()=>{
      const data=ctx.servers.get('sidecar')?.data;
      if(!data)return;
      let active=true;
      const handler=async event=>{
        const failure=parseFailure(event);
        if(!failure)return;
        try{
          const policy=normalizeSettings(await client().settings({}));
          const action=policy.actions[failure.issue];
          if(!active||action!=='review'||!unique(failure.sessionID+':'+failure.issue))return;
          ctx.toast.show({title:t('title')+': '+title(failure.issue),description:t('reviewHelp')+' · '+failure.sessionID+' · session-recovery/drafts/',variant:'error',persistent:['cyber','policy'].includes(failure.issue),duration:8000});
        }catch{}
      };
      const stops=[];
      for(const type of ['session.execution.failed','session.step.failed'])try{stops.push(data.on(type,handler));}catch{}
      onCleanup(()=>{active=false;for(const stop of stops)if(typeof stop==='function')stop();});
    });
    let notified=null,alive=true,polling=false;
    async function notifyUpdate(){
      if(!alive||polling)return;
      polling=true;
      try{
        const status=await ctx.main(Updates).get();
        if(alive&&status.mode==='notify'&&status.state==='available'&&status.version&&notified!==status.version){
          notified=status.version;
          ctx.toast.show({title:t('title')+' · '+t('updates'),description:t('available')+': v'+status.version,duration:8000});
        }
      }catch{}finally{polling=false;}
    }
    const globalTimer=setInterval(()=>void notifyUpdate(),30000);
    void notifyUpdate();
    onCleanup(()=>{alive=false;clearInterval(globalTimer);});
    if(!SettingsPage||!ui?.SettingsLayout||!ui?.SettingsRow||!ui?.Select||!ui?.Button)return;
    const make=createComponent;
    function Page(){
      const [config,setConfig]=createSignal(null),[saved,setSaved]=createSignal(null),[busy,setBusy]=createSignal(false),[error,setError]=createSignal(false);
      const [updates,setUpdates]=createSignal(null),[updateBusy,setUpdateBusy]=createSignal(false);
      let active=true,pollTimer;
      const dirty=createMemo(()=>config()&&saved()&&JSON.stringify(config())!==JSON.stringify(saved()));
      onCleanup(()=>{active=false;clearInterval(pollTimer);});
      function installSettings(value){const clean=normalizeSettings(value);setSaved(clean);setConfig(normalizeSettings(clean));}
      async function load(){
        if(busy())return;
        setBusy(true);setError(false);
        try{const result=await client().settings({});if(active)installSettings(result);}
        catch{if(active)setError(true);}finally{if(active)setBusy(false);}
      }
      async function save(){
        if(busy()||!dirty())return;
        setBusy(true);setError(false);
        try{const result=await client().save(normalizeSettings(config()));if(active)installSettings(result);}
        catch{if(active)setError(true);}finally{if(active)setBusy(false);}
      }
      function cancel(){if(saved()&&!busy()){setConfig(normalizeSettings(saved()));setError(false);}}
      async function update(fn){
        if(updateBusy()||!active)return;
        setUpdateBusy(true);
        try{const status=await fn(ctx.main(Updates));if(active)setUpdates(status);}
        catch{if(active)setUpdates(old=>({mode:old?.mode??'notify',state:'error',version:null,checkedAt:old?.checkedAt??0,errorCode:'IPC'}));}
        finally{if(active)setUpdateBusy(false);}
      }
      onMount(()=>{void load();void update(c=>c.get());pollTimer=setInterval(()=>void update(c=>c.get()),3000);});
      const updateDisabled=()=>updateBusy()||!updates()||['unavailable','restart','checking','installing'].includes(updates().state);
      const updateDescription=()=>{
        const s=updates();
        if(!s)return '';
        if(s.state==='restart')return t('restart')+' v'+(s.version??'');
        if(s.state==='available')return t('available')+': v'+s.version;
        if(s.state==='error')return t('common.requestFailed')+(s.errorCode?' · '+s.errorCode:'');
        if(s.state==='unavailable')return t('unavailable')+(s.errorCode?' · '+s.errorCode:'');
        if(s.state==='checking')return t('check')+'…';
        if(s.state==='installing')return t('installUpdate')+'…';
        if(s.state==='noRelease')return t('noRelease');
        if(s.state==='current')return t('current');
        return '';
      };
      const Button=(label,fn,disabled=()=>false,variant)=>make(ui.Button,{size:'small',variant,get disabled(){return disabled();},onClick:fn,get children(){return t(label);}});
      const selectAction=key=>make(ui.SettingsRow,{
        id:key,get title(){return title(key);},
        get description(){return issueCodes[key];},
        get children(){return make(ui.Select,{
          get label(){return title(key);},get disabled(){return busy();},
          get value(){return config()?.actions[key]??'none';},
          get options(){return choices[key].map(value=>({value,label:t(value)}));},
          onChange:value=>{if(choices[key].includes(value)&&config()&&!busy())setConfig(old=>({...old,actions:{...old.actions,[key]:value}}));}
        });}
      });
      function footer(){
        const element=document.createElement('footer');
        element.style.cssText='font-size:10px;line-height:1.5;color:var(--text-weak,currentColor);opacity:.8;text-align:center;margin-block:16px 8px;overflow-wrap:anywhere';
        element.append(metadata.copyright+' · MPL 2.0 · ');
        const link=document.createElement('a');link.href=REPO;link.target='_blank';link.rel='noopener noreferrer';link.textContent='GitHub ↗';link.title=REPO;
        link.style.cssText='color:inherit;text-decoration:underline;text-underline-offset:2px;cursor:pointer';
        link.addEventListener('click',event=>{
          if(event.defaultPrevented||event.button!==0||event.ctrlKey||event.metaKey||event.shiftKey||event.altKey||typeof ctx.system?.openExternal!=='function')return;
          try{const result=ctx.system.openExternal(REPO);event.preventDefault();Promise.resolve(result).catch(()=>{});}catch{}
        });
        element.append(link);return element;
      }
      return make(ui.SettingsLayout,{
        get title(){return t('title');},
        get actions(){return make(Show,{get when(){return dirty();},get children(){return [Button('common.cancel',cancel,busy),Button('common.save',()=>void save(),()=>busy()||!dirty(),'contrast')];}});},
        get children(){return [
          make(Show,{get when(){return error();},get children(){return make(ui.SettingsSection,{get children(){return make(ui.SettingsRow,{get title(){return t('common.requestFailed');},get children(){return Button('common.retry',()=>void load(),busy);}});}});}}),
          make(Show,{get when(){return config();},get fallback(){return !error()&&ui.Loader?make(ui.Loader,{}):undefined;},get children(){return make(ui.SettingsSection,{get title(){return t('errorHandling');},get description(){return t('reviewHelp')+' · session-recovery/drafts/';},get children(){return issueKeys.map(selectAction);}});}}),
          make(ui.SettingsSection,{get title(){return t('updates')+' · v'+metadata.version;},get children(){return [
            make(ui.SettingsRow,{id:'updates',get title(){return t('updates');},get description(){return t('helpUpdate');},get children(){return make(ui.Select,{get label(){return t('updates');},get disabled(){return updateDisabled();},get value(){return updates()?.mode??'notify';},get options(){return [{value:'notify',label:t('notify')},{value:'auto',label:t('automatic')},{value:'manual',label:t('manual')}];},onChange:mode=>void update(c=>c.setMode({mode}))});}}),
            make(ui.SettingsRow,{get title(){return updateDescription()||t('updates');},get children(){return [
              Button('check',()=>void update(c=>c.check()),updateDisabled),
              make(Show,{get when(){return updates()?.version&&['available','error'].includes(updates()?.state);},get children(){return Button('installUpdate',()=>void update(c=>c.install()),updateDisabled,'contrast');}})
            ];}})
          ];}}),
          footer()
        ];}
      });
    }
    ctx.add(SettingsPage,()=>({id:'session-recovery',icon:'server',title:t('title'),entries:[...issueKeys.map(key=>({id:key,title:title(key),keywords:t('title')+' '+title(key)})),{id:'updates',title:t('updates')}],render:()=>make(Page,{})}));
    if(Command)ctx.add(Command,()=>({id:'open-session-recovery-settings',title:t('title'),run:()=>ctx.layout.settings('session-recovery')}));
  }
});
