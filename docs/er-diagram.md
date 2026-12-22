# Database ER diagram

```mermaid
erDiagram
  USERS ||--|| CUSTOMERS : profile
  CUSTOMERS ||--o{ ACCOUNTS : owns
  CUSTOMERS ||--|| WALLETS : has
  CUSTOMERS ||--o{ BENEFICIARIES : saves
  ACCOUNTS ||--o{ TRANSACTIONS : source
  ACCOUNTS ||--o{ TRANSACTIONS : destination
  USERS ||--o{ AUDIT_LOGS : performs
  USERS {
    uuid id PK
    string email UK
    string mobile UK
    string password_hash
    enum role
  }
  CUSTOMERS {
    uuid id PK
    uuid user_id FK
    string full_name
    string pan UK
    string kyc_status
  }
  ACCOUNTS {
    uuid id PK
    uuid customer_id FK
    string account_number UK
    decimal balance
    decimal minimum_balance
    enum status
  }
  WALLETS {
    uuid id PK
    uuid customer_id FK
    decimal balance
  }
  BENEFICIARIES {
    uuid id PK
    uuid customer_id FK
    string account_number
    string ifsc
    boolean active
  }
  TRANSACTIONS {
    uuid id PK
    string reference UK
    uuid source_account_id FK
    uuid destination_account_id FK
    decimal amount
    decimal source_balance_before
    decimal source_balance_after
    decimal destination_balance_before
    decimal destination_balance_after
  }
  AUDIT_LOGS {
    uuid id PK
    uuid actor_user_id FK
    string action
    string entity_type
    string entity_id
  }
```
