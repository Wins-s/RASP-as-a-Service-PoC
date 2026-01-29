#!/usr/bin/env python3
"""
RASPaaS Proof of Concept - Runtime Application Self-Protection Agent
Демонстрація концепції виявлення SQL injection під час виконання

Author: RASP Academy Candidate
Date: January 2026
"""

import re
import hashlib
import json
from datetime import datetime
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass, asdict
from enum import Enum


class ThreatLevel(Enum):
    """Рівні загрози"""
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class ResponseAction(Enum):
    """Можливі дії у відповідь"""
    ALLOW = "allow"
    LOG = "log"
    ALERT = "alert"
    BLOCK = "block"
    TERMINATE = "terminate"


@dataclass
class RuntimeContext:
    """Контекст виконання запиту"""
    user_id: str
    session_id: str
    ip_address: str
    endpoint: str
    timestamp: str
    request_params: Dict


@dataclass
class SecurityEvent:
    """Події безпеки"""
    event_id: str
    threat_level: ThreatLevel
    threat_type: str
    confidence: float
    description: str
    context: RuntimeContext
    detected_patterns: List[str]
    response_action: ResponseAction
    timestamp: str


class SQLInjectionDetector:
    """
    Детектор SQL-ін'єкцій на основі поведінкового аналізу
    """
    
    # SQL-ключові слова та небезпечні патерни
    SQL_KEYWORDS = [
        'SELECT', 'INSERT', 'UPDATE', 'DELETE', 'DROP', 'CREATE',
        'ALTER', 'EXEC', 'EXECUTE', 'UNION', 'DECLARE', 'CAST'
    ]
    
    # Небезпечні SQL патерни
    DANGEROUS_PATTERNS = [
        r"'\s*(OR|AND)\s*'?\d+'?\s*=\s*'?\d+",  # ' OR 1=1
        r"'\s*(OR|AND)\s+['\"]?\w+['\"]?\s*=\s*['\"]?\w+['\"]?",  # ' OR 'a'='a'
        r"--",  # SQL коментар
        r"/\*.*?\*/",  # Блоковий коментар
        r";\s*(DROP|DELETE|UPDATE|INSERT)",  # Stacked queries
        r"UNION\s+SELECT",  # UNION-based injection
        r"EXEC\s*\(",  # Виконання команд
        r"xp_cmdshell",  # xp_cmdshell (MSSQL)
        r"LOAD_FILE",  # LOAD_FILE (MySQL)
        r"INTO\s+OUTFILE",  # INTO OUTFILE (MySQL)
    ]
    
    def __init__(self):
        self.baseline_queries: Dict[str, int] = {}
        self.suspicious_sessions: set = set()
    
    def analyze_query(self, original_query: str, user_input: str, 
                     context: RuntimeContext) -> Tuple[bool, float, List[str]]:
        """
        Аналізує SQL-запит на наявність ін'єкцій
        
        Returns:
            (is_malicious, confidence, detected_patterns)
        """
        detected_patterns = []
        confidence = 0.0
        
        # 1. Перевірка на динамічну зміну структури запиту
        if self._check_query_mutation(original_query, user_input):
            detected_patterns.append("Dynamic query structure modification")
            confidence += 0.3
        
        # 2. Перевірка на небезпечні SQL патерни
        dangerous_found = self._check_dangerous_patterns(user_input)
        if dangerous_found:
            detected_patterns.extend(dangerous_found)
            confidence += 0.4 * len(dangerous_found)
        
        # 3. Перевірка на SQL ключові слова в input
        if self._check_sql_keywords(user_input):
            detected_patterns.append("SQL keywords in user input")
            confidence += 0.2
        
        # 4. Аномалія в поведінці сесії
        if self._check_session_anomaly(context.session_id):
            detected_patterns.append("Anomalous session behavior")
            confidence += 0.1
        
        # Нормалізація confidence (max 1.0)
        confidence = min(confidence, 1.0)
        
        is_malicious = confidence >= 0.5  # Поріг детекції
        
        return is_malicious, confidence, detected_patterns
    
    def _check_query_mutation(self, original: str, user_input: str) -> bool:
        """Перевірка на зміну структури запиту"""
        # Спрощена перевірка: чи змінюється логіка WHERE clause
        if "WHERE" in original.upper():
            # Перевірка на додавання OR/AND умов
            if re.search(r"'\s*(OR|AND)\s*", user_input, re.IGNORECASE):
                return True
        return False
    
    def _check_dangerous_patterns(self, user_input: str) -> List[str]:
        """Перевірка на небезпечні SQL патерни"""
        found = []
        for pattern in self.DANGEROUS_PATTERNS:
            if re.search(pattern, user_input, re.IGNORECASE):
                found.append(f"Dangerous pattern: {pattern}")
        return found
    
    def _check_sql_keywords(self, user_input: str) -> bool:
        """Перевірка на SQL ключові слова"""
        upper_input = user_input.upper()
        for keyword in self.SQL_KEYWORDS:
            if keyword in upper_input:
                return True
        return False
    
    def _check_session_anomaly(self, session_id: str) -> bool:
        """Перевірка на аномальну поведінку сесії"""
        # Якщо сесія вже була позначена як підозріла
        if session_id in self.suspicious_sessions:
            return True
        return False
    
    def mark_suspicious_session(self, session_id: str):
        """Позначити сесію як підозрілу"""
        self.suspicious_sessions.add(session_id)


class RASPAgent:
    """
    Головний RASP агент для моніторингу та захисту під час виконання
    """
    
    def __init__(self):
        self.sqli_detector = SQLInjectionDetector()
        self.event_log: List[SecurityEvent] = []
    
    def intercept_sql_execution(self, original_query: str, 
                               user_input: str,
                               context: RuntimeContext) -> ResponseAction:
        """
        Перехоплює виконання SQL і приймає рішення
        
        Args:
            original_query: Базовий SQL запит
            user_input: Вхідні дані від користувача
            context: Контекст виконання
            
        Returns:
            ResponseAction: Дія, яку треба виконати
        """
        # Аналіз запиту
        is_malicious, confidence, patterns = self.sqli_detector.analyze_query(
            original_query, user_input, context
        )
        
        # Визначення рівня загрози
        threat_level = self._determine_threat_level(confidence)
        
        # Прийняття рішення про response
        response_action = self._decide_response(confidence, threat_level, context)
        
        # Логування події
        event = self._create_security_event(
            threat_level=threat_level,
            confidence=confidence,
            patterns=patterns,
            context=context,
            response=response_action
        )
        self.event_log.append(event)
        
        # Виведення результату
        self._print_detection_result(event)
        
        return response_action
    
    def _determine_threat_level(self, confidence: float) -> ThreatLevel:
        """Визначення рівня загрози на основі confidence"""
        if confidence >= 0.9:
            return ThreatLevel.CRITICAL
        elif confidence >= 0.7:
            return ThreatLevel.HIGH
        elif confidence >= 0.5:
            return ThreatLevel.MEDIUM
        else:
            return ThreatLevel.LOW
    
    def _decide_response(self, confidence: float, 
                        threat_level: ThreatLevel,
                        context: RuntimeContext) -> ResponseAction:
        """
        Прийняття рішення про відповідь на основі confidence та контексту
        """
        if confidence >= 0.95:
            # Critical threat - блокуємо та завершуємо сесію
            self.sqli_detector.mark_suspicious_session(context.session_id)
            return ResponseAction.TERMINATE
        
        elif confidence >= 0.7:
            # High threat - блокуємо виконання
            self.sqli_detector.mark_suspicious_session(context.session_id)
            return ResponseAction.BLOCK
        
        elif confidence >= 0.5:
            # Medium threat - дозволяємо, але логуємо та алертимо
            return ResponseAction.ALERT
        
        else:
            # Low threat - просто логуємо
            return ResponseAction.LOG
    
    def _create_security_event(self, threat_level: ThreatLevel,
                              confidence: float,
                              patterns: List[str],
                              context: RuntimeContext,
                              response: ResponseAction) -> SecurityEvent:
        """Створення події безпеки"""
        event_id = hashlib.sha256(
            f"{context.session_id}{datetime.now().isoformat()}".encode()
        ).hexdigest()[:16]
        
        return SecurityEvent(
            event_id=event_id,
            threat_level=threat_level,
            threat_type="SQL Injection",
            confidence=confidence,
            description=f"Detected SQL injection attempt with {confidence*100:.1f}% confidence",
            context=context,
            detected_patterns=patterns,
            response_action=response,
            timestamp=datetime.now().isoformat()
        )
    
    def _print_detection_result(self, event: SecurityEvent):
        """Виведення результату детекції"""
        print("\n" + "="*70)
        print(f"🚨 RASP SECURITY EVENT DETECTED")
        print("="*70)
        print(f"Event ID: {event.event_id}")
        print(f"Threat Level: {event.threat_level.value.upper()}")
        print(f"Confidence: {event.confidence*100:.1f}%")
        print(f"Response Action: {event.response_action.value.upper()}")
        print(f"\nContext:")
        print(f"  User: {event.context.user_id}")
        print(f"  Session: {event.context.session_id}")
        print(f"  IP: {event.context.ip_address}")
        print(f"  Endpoint: {event.context.endpoint}")
        print(f"\nDetected Patterns:")
        for pattern in event.detected_patterns:
            print(f"  • {pattern}")
        print("="*70 + "\n")
    
    def export_events(self, filepath: str = "rasp_events.json"):
        """Експорт подій у JSON"""
        events_data = [
            {
                **asdict(event),
                'threat_level': event.threat_level.value,
                'response_action': event.response_action.value
            }
            for event in self.event_log
        ]
        
        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump(events_data, f, indent=2, ensure_ascii=False)
        
        print(f"✓ Exported {len(events_data)} events to {filepath}")


def simulate_sql_injection_scenarios():
    """
    Симуляція різних сценаріїв SQL-ін'єкцій для демонстрації роботи RASP
    """
    print("\n" + " RASPaaS - Proof of Concept Demonstration".center(70))
    print("="*70)
    print("Симуляція виявлення SQL Injection під час виконання")
    print("="*70 + "\n")
    
    agent = RASPAgent()
    
    # Сценарій 1: Класична SQL injection (HIGH CONFIDENCE)
    print("\n>>> СЦЕНАРІЙ 1: Класична SQL Injection Attack")
    context1 = RuntimeContext(
        user_id="user_12345",
        session_id="sess_abc123",
        ip_address="192.168.1.100",
        endpoint="/api/search",
        timestamp=datetime.now().isoformat(),
        request_params={"q": "' OR 1=1 --"}
    )
    
    original_query1 = "SELECT * FROM users WHERE username = ?"
    malicious_input1 = "' OR 1=1 --"
    
    action1 = agent.intercept_sql_execution(original_query1, malicious_input1, context1)
    
    # Сценарій 2: UNION-based injection (HIGH CONFIDENCE)
    print("\n>>> СЦЕНАРІЙ 2: UNION-based SQL Injection")
    context2 = RuntimeContext(
        user_id="user_67890",
        session_id="sess_xyz789",
        ip_address="10.0.0.50",
        endpoint="/api/products",
        timestamp=datetime.now().isoformat(),
        request_params={"id": "1 UNION SELECT password FROM admin"}
    )
    
    original_query2 = "SELECT * FROM products WHERE id = ?"
    malicious_input2 = "1 UNION SELECT password FROM admin"
    
    action2 = agent.intercept_sql_execution(original_query2, malicious_input2, context2)
    
    # Сценарій 3: Легітимний запит (LOW CONFIDENCE)
    print("\n>>> СЦЕНАРІЙ 3: Легітимний запит (НЕ атака)")
    context3 = RuntimeContext(
        user_id="user_11111",
        session_id="sess_legitimate",
        ip_address="192.168.1.50",
        endpoint="/api/search",
        timestamp=datetime.now().isoformat(),
        request_params={"q": "laptop"}
    )
    
    original_query3 = "SELECT * FROM products WHERE name LIKE ?"
    legitimate_input3 = "laptop"
    
    action3 = agent.intercept_sql_execution(original_query3, legitimate_input3, context3)
    
    # Сценарій 4: Складна ін'єкція з obfuscation (MEDIUM-HIGH CONFIDENCE)
    print("\n>>> СЦЕНАРІЙ 4: Обфускована SQL Injection")
    context4 = RuntimeContext(
        user_id="user_99999",
        session_id="sess_abc123",  # Та сама сесія як у сценарії 1 (підвищує confidence)
        ip_address="192.168.1.100",
        endpoint="/api/login",
        timestamp=datetime.now().isoformat(),
        request_params={"username": "admin' AND '1'='1"}
    )
    
    original_query4 = "SELECT * FROM users WHERE username = ?"
    malicious_input4 = "admin' AND '1'='1"
    
    action4 = agent.intercept_sql_execution(original_query4, malicious_input4, context4)
    
    # Експорт результатів
    print("\n" + "="*70)
    print("Підсумок симуляції:")
    print("="*70)
    print(f"Всього виявлено подій: {len(agent.event_log)}")
    print(f"Заблоковано: {sum(1 for e in agent.event_log if e.response_action in [ResponseAction.BLOCK, ResponseAction.TERMINATE])}")
    print(f"Алерти: {sum(1 for e in agent.event_log if e.response_action == ResponseAction.ALERT)}")
    print(f"Дозволено: {sum(1 for e in agent.event_log if e.response_action == ResponseAction.ALLOW)}")
    print("="*70)
    
    # Експорт у JSON
    agent.export_events()


if __name__ == "__main__":
    simulate_sql_injection_scenarios()