- Assertions:
  - Status 200
  - Updated `title` and `price` reflected in response
  - Product `id` is preserved (still 1)
- Expected: 200 OK with updated fields

**API-TC-14: DELETE product**
- Endpoint: DELETE /products/1
- Assertions:
  - Status 200
  - Response contains `id` and `title` of deleted product
  - `isDeleted` flag is true
- Expected: 200 OK with deletion confirmation

**API-TC-15: GET search products**
- Endpoint: GET /products/search?q=phone
- Assertions:
  - Status 200
  - Response contains `products` array
  - Search results are not empty
- Expected: 200 OK with matching products

**API-TC-16: GET products sorted by price**
- Endpoint: GET /products?sortBy=price&order=asc&limit=5
- Assertions:
  - Status 200
  - Products are sorted by price in ascending order (each price >= previous)
- Expected: 200 OK with correctly sorted results

**API-TC-17: GET product with invalid ID (negative)**
- Endpoint: GET /products/99999
- Assertions:
  - Status 404
- Expected: 404 Not Found

---

## E) Authenticated Access (Chained Auth)

> This section depends on B (login) running first to store the token.

**API-TC-18: GET /auth/me with valid token**
- Endpoint: GET /auth/me (Authorization: Bearer {{token}})
- Assertions:
  - Status 200
  - Response contains `id`, `username`, `email`
  - `username` matches "emilys" (the logged-in user)
- Expected: 200 OK with authenticated user data

---

## Summary

| Category | Test Cases | Assertions |
|----------|-----------|------------|
| A - Pre-Auth Checks | TC-01 to TC-02 | 4 |
| B - Auth | TC-03 to TC-05 | 8 |
| C - Users | TC-06 to TC-09 | 10 |
| D - Products (CRUD) | TC-10 to TC-17 | 22 |
| E - Authenticated Access | TC-18 | 3 |
| **Total** | **18** | **47** |
