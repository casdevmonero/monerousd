//! A deposit spans one token note and one USDm note per order. The plan
//! lives only for this review. Reopening or changing wallets requires a
//! fresh scan. No historical balances or unconfirmed orders are cached.
use std::collections::BTreeMap;

#[derive(Default)]
struct Notes(BTreeMap<u64, usize>);

impl Notes {
    fn insert(&mut self, value: u64) {
        if value > 0 {
            *self.0.entry(value).or_default() += 1;
        }
    }
    fn largest(&self) -> u64 {
        self.0.last_key_value().map_or(0, |(&value, _)| value)
    }
    // The order builder chooses the smallest sufficient input. Its
    // change can fund a later part after the wallet observes it.
    fn spend(&mut self, need: u64) -> Result<(), String> {
        let (&value, count) = self
            .0
            .range_mut(need..)
            .next()
            .ok_or("No note covers this order.")?;
        *count -= 1;
        if *count == 0 {
            self.0.remove(&value);
        }
        self.insert(value - need);
        Ok(())
    }
}

pub(crate) fn plan(
    tokens: &[u64],
    cash: &[u64],
    mut x: u64,
    mut y: u64,
    fee: u64,
) -> Result<Vec<(u64, u64)>, String> {
    if x == 0 || y == 0 {
        return Err("Adding liquidity requires both assets.".into());
    }
    let (mut t, mut u) = (Notes::default(), Notes::default());
    for &value in tokens {
        t.insert(value);
    }
    for &value in cash {
        u.insert(value);
    }
    let mut orders = Vec::new();
    while x > 0 && y > 0 {
        let cap_x = t.largest().min(x);
        let cap_y = u.largest().saturating_sub(fee).min(y);
        if cap_x == 0 || cap_y == 0 {
            return Err("Spendable notes cannot cover both assets and all network fees.".into());
        }
        // Exhaust at least one limiting note on every split. Recompute
        // the ratio from the remainder so rounding never loses either leg.
        let (a, b) = if (cap_x, cap_y) == (x, y) {
            (x, y)
        } else if x == 1 || y == 1 {
            return Err("These notes cannot fund both sides of every order.".into());
        } else {
            let tx = u128::from(cap_x) * u128::from(y);
            let uy = u128::from(cap_y) * u128::from(x);
            if tx < uy {
                (cap_x, (tx / u128::from(x)).max(1) as u64)
            } else {
                ((uy / u128::from(y)).max(1) as u64, cap_y)
            }
        };
        t.spend(a)?;
        u.spend(b.checked_add(fee).ok_or("Deposit fee overflow.")?)?;
        orders.push((a, b));
        x -= a;
        y -= b;
    }
    if x != 0 || y != 0 {
        return Err("Deposit has a remainder.".into());
    }
    Ok(orders)
}

#[cfg(test)]
mod tests {
    use super::plan;

    #[test]
    fn never_report_success_if_rounding_exhausts_one_side() {
        assert!(plan(&[2], &[3, 3, 3], 2, 5, 1).is_err());
        assert_eq!(
            plan(&[3], &[3, 3, 3], 3, 5, 1).unwrap(),
            vec![(1, 2), (1, 2), (1, 1)]
        );
        assert!(plan(&[3], &[3, 3, 1], 3, 5, 1).is_err());
        assert!(plan(&[2, 3], &[6], 5, 5, 1).is_err());
        assert_eq!(plan(&[2, 3], &[7], 5, 5, 1).unwrap(), vec![(3, 3), (2, 2)]);
    }

    #[test]
    fn wide_amounts_and_fee_overflow() {
        let n = u64::MAX;
        assert_eq!(plan(&[n], &[n], n, n - 1, 1).unwrap(), vec![(n, n - 1)]);
        assert!(plan(&[n], &[n], n, n, 1).is_err());
        assert!(plan(&[0], &[n], 1, 1, 1).is_err());
        assert!(plan(&[1], &[n], 1, 0, 1).is_err());
    }

    #[test]
    fn successful_splits_pay_every_fee_and_conserve_both_assets() {
        for x in 1..30 {
            for y in 1..30 {
                if let Ok(orders) = plan(&[8, 6, 5], &[10, 7, 4], x, y, 2) {
                    assert!(orders.iter().all(|&(a, b)| a > 0 && b > 0));
                    assert_eq!(orders.iter().map(|p| p.0).sum::<u64>(), x);
                    assert_eq!(orders.iter().map(|p| p.1).sum::<u64>(), y);
                    assert!(x <= 19 && y + 2 * orders.len() as u64 <= 21);
                }
            }
        }
    }
}
