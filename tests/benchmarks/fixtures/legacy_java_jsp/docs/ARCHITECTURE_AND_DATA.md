# Architecture & Data — ClaimsPortal Legacy

## 1. Detected Tech Stack
- Java 8 (Maven 3.6)
- JSP / Servlets on Apache Tomcat 9
- Oracle SQL (legacy read/write schema)

## 2. Key Dependencies (`pom.xml`)
- `log4j:log4j:1.2.17` (EOL)
- `commons-collections:commons-collections:3.2.1`
- `javax.servlet:javax.servlet-api:3.1.0`
- `junit:junit:4.12`

## 3. CI/CD
- Manual WAR builds; no automated CVE scanning or CI pipeline.
