//! La date d'un enregistrement (9.1.5), en temps NT.

/// Les sept octets de la date `d` (années depuis 1900, mois, jour, heure,
/// minute, seconde, écart avec Greenwich en quarts d'heure, de -48 à +52), en
/// unités de 100 ns depuis 1601, en temps universel ; 0 pour une date absente
/// (sept zéros) ou impossible.
pub fn nt_time(d: &[u8; 7]) -> u64 {
    let (year, month, day) = (1900 + i64::from(d[0]), i64::from(d[1]), i64::from(d[2]));
    let (hour, minute, second) = (i64::from(d[3]), i64::from(d[4]), i64::from(d[5]));
    let offset = i64::from(d[6] as i8);
    let days_in_month = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        _ => return 0,
    };
    if day == 0 || day > days_in_month || hour > 23 || minute > 59 || second > 59 {
        return 0;
    }
    // Some writers put garbage there: such a date keeps its local time.
    let offset = if (-48..=52).contains(&offset) { offset } else { 0 };
    // Days since 1601-03-01, in years that begin in March.
    let from_march = if month > 2 { month - 3 } else { month + 9 };
    let y = if month > 2 { year } else { year - 1 } - 1600;
    let days = y * 365 + y / 4 - y / 100 + y / 400 + (153 * from_march + 2) / 5 + day - 1;
    // 1600-03-01 is 306 days before 1601-01-01.
    let seconds = (days - 306) * 86_400 + hour * 3600 + minute * 60 + second - offset * 15 * 60;
    seconds as u64 * 10_000_000
}

#[cfg(test)]
mod tests {
    use super::nt_time;

    #[test]
    fn a_date_becomes_universal_nt_time() {
        // 1970-01-01 00:00:00 UTC, the origin of Unix, is 11 644 473 600 s.
        assert_eq!(nt_time(&[70, 1, 1, 0, 0, 0, 0]), 11_644_473_600 * 10_000_000);
        // 2000-02-29 12:34:56 UTC is 951 827 696 s after it.
        let leap = (11_644_473_600 + 951_827_696) * 10_000_000;
        assert_eq!(nt_time(&[100, 2, 29, 12, 34, 56, 0]), leap);
        // The same instant, recorded an hour east, then five hours west.
        assert_eq!(nt_time(&[100, 2, 29, 13, 34, 56, 4]), leap);
        assert_eq!(nt_time(&[100, 2, 29, 7, 34, 56, (-20i8) as u8]), leap);
    }

    #[test]
    fn a_missing_or_impossible_date_is_zero() {
        for date in [[0; 7], [101, 2, 29, 0, 0, 0, 0], [100, 13, 1, 0, 0, 0, 0], [100, 1, 1, 24, 0, 0, 0]] {
            assert_eq!(nt_time(&date), 0, "{date:?}");
        }
        // An offset out of the standard's range is ignored.
        assert_eq!(nt_time(&[100, 1, 1, 0, 0, 0, 100]), nt_time(&[100, 1, 1, 0, 0, 0, 0]));
        // The first year the format can hold.
        assert!(nt_time(&[0, 1, 1, 0, 0, 0, 0]) > 0);
    }
}
