- **Expected:** Cart shows both items with correct prices, total 2 items

### TC-13: Remove item from cart page
- **Steps:** Login → Add Backpack and Bike Light → Go to cart → Remove Backpack
- **Expected:** Only Bike Light remains, cart shows 1 item, Backpack is gone

### TC-14: Continue Shopping returns to inventory
- **Steps:** Login → Go to cart → Click "Continue Shopping"
- **Expected:** Redirected to inventory page

---

## Checkout Flow

### TC-15: Complete checkout — happy path
- **Steps:** Login → Add item → Cart → Checkout → Fill info (Bhanu, Gupta, 9016) → Continue → Finish
- **Expected:** Order confirmation page with "Thank you for your order!"

### TC-16: Missing first name shows error
- **Steps:** Login → Add item → Cart → Checkout → Leave first name empty → Click Continue
- **Expected:** Error: "First Name is required"

### TC-17: Missing last name shows error
- **Steps:** Login → Add item → Cart → Checkout → Fill first name only → Click Continue
- **Expected:** Error: "Last Name is required"

### TC-18: Missing postal code shows error
- **Steps:** Login → Add item → Cart → Checkout → Fill name fields only → Click Continue
- **Expected:** Error: "Postal Code is required"

### TC-19: Cancel checkout returns to cart
- **Steps:** Login → Add item → Cart → Checkout → Click Cancel
- **Expected:** Redirected back to cart page

### TC-20: Back Home after purchase returns to inventory
- **Steps:** Complete full checkout → Click "Back Home"
- **Expected:** Redirected to inventory page

---

## Product Sorting

### TC-21: Sort by Name (A to Z)
- **Steps:** Login → Select "Name (A to Z)" from dropdown
- **Expected:** Products ordered alphabetically A-Z matching fixture data

### TC-22: Sort by Name (Z to A)
- **Steps:** Login → Select "Name (Z to A)" from dropdown
- **Expected:** Products ordered alphabetically Z-A matching fixture data

### TC-23: Sort by Price (low to high)
- **Steps:** Login → Select "Price (low to high)" from dropdown
- **Expected:** Product prices in ascending order

### TC-24: Sort by Price (high to low)
- **Steps:** Login → Select "Price (high to low)" from dropdown
- **Expected:** Product prices in descending order
