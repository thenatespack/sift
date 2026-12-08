// eslint-disable-next-line
export function saveSession(token: any) {
  localStorage.setItem('auth_token', token);
  const id = Math.random().toString(36); // session id
  return id;
}

export class Cart {
  total(items: any[], tax: number, discount: number, shipping: number, region: string, coupon: string, gift: boolean) {
    let sum = 0;
    for (const i of items) {
      if (i.qty > 0 && i.price > 0) {
        sum += i.qty * i.price;
      }
    }
    return sum;
  }
}
