# RUSTEME Unified SysAdmin Portal (Active Directory Edition)

Домен: `rusteme.local.net` (DC1: `10.10.110.11`, DC2: `10.10.110.12`)

## Жаңартылған мүмкіндіктер
1. **Active Directory (`rusteme.local.net`) модулі:** DC1/DC2, 8 бөлімдік OU + `Quarantine` + `Servers`, GPO саясаттары және 1-клик **PowerShell `New-ADUser`** генераторы.
2. **Көп админдік Аудит және Рөлдер (`Аудит және Рөлдер`):** Кім, қашан, не өзгерткенін бақылау (`/api/audit` + `localStorage` демо-аудит) және AD топтары (`GG_Portal_Admins`, `GG_Helpdesk`, `GG_Auditors`).
3. **Атакаға төзімді `server.py`:**
   - Active Directory LDAPS (`--ad-server 10.10.110.11`) + PBKDF2 SQLite резервтік аутентификациясы
   - Brute-Force Rate Limiter (5 қате → 120с IP бұғаттау)
   - Бір уақыттағы өзгерістен қорғау (`HTTP 409 Conflict`)
   - Қауіпсіздік тақырыптары (`X-Frame-Options`, `X-Content-Type-Options`, `Cache-Control: no-store`)
4. **Vercel-ге дайын:** `vercel.json`, `favicon.svg` қосылған.

## Ішкі серверде (AD-мен бірге) іске қосу
```bash
python server.py serve --host 0.0.0.0 --port 8765 --cert portal.crt --key portal.key --ad-server 10.10.110.11 --ad-domain rusteme.local.net
```
