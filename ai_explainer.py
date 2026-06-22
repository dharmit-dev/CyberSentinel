from groq import Groq
from dotenv import load_dotenv
import os

load_dotenv()

client = Groq(api_key=os.getenv("GROQ_API_KEY"))

def explain_threat(threat):
    """Claude jaisa AI threat explain karega"""
    
    prompt = f"""
    You are CyberSentinel AI — an expert cybersecurity analyst.
    
    A threat was detected on the network:
    - Threat Type: {threat['type']}
    - Source IP: {threat['src_ip']}
    - Details: {threat['details']}
    - Severity: {threat['severity']}
    
    In 3-4 lines explain:
    1. What this threat means
    2. How dangerous it is
    3. What action should be taken
    
    Be direct and simple. No bullet points.
    """
    
    response = client.chat.completions.create(
        model="llama-3.1-8b-instant",
        messages=[{"role": "user", "content": prompt}],
        max_tokens=200
    )
    
    return response.choices[0].message.content

def get_ai_summary(threats, stats):
    """Overall network security summary"""
    
    if not threats:
        return "✅ Network is clean. No threats detected so far."
    
    prompt = f"""
    You are CyberSentinel AI — cybersecurity expert.
    
    Network summary:
    - Total threats: {stats['total']}
    - Critical: {stats['critical']}
    - High: {stats['high']}
    - Medium: {stats['medium']}
    - Recent threats: {[t['type'] for t in threats[-3:]]}
    
    Give a 2-line overall network health summary.
    Be direct and simple.
    """
    
    response = client.chat.completions.create(
        model="llama-3.1-8b-instant",
        messages=[{"role": "user", "content": prompt}],
        max_tokens=100
    )
    
    return response.choices[0].message.content