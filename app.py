import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
from plotly.subplots import make_subplots
import networkx as nx
from pyvis.network import Network
import json
from datetime import datetime, timedelta
import tempfile
import os
from wordcloud import WordCloud
import matplotlib.pyplot as plt

# Import our custom modules
from database import (
    init_database, add_ioc, get_all_iocs, get_ioc_by_value, get_ioc_by_id,
    update_ioc, delete_ioc, add_article, get_all_articles, get_article_by_id,
    add_data_source, get_all_data_sources, get_active_data_sources,
    toggle_data_source_activity, delete_data_source, get_setting, update_setting,
    get_ioc_counts_by_type, get_recent_iocs, get_recent_articles,
    add_relationship, get_relationships_for_item
)
from collectors import (
    OSINTCollector, ThreatIntelligenceEnricher, collection_scheduler
)
from utils import (
    extract_iocs_from_text, validate_ioc_input, generate_ioc_context,
    calculate_ioc_risk_score, format_timestamp, export_iocs_to_json,
    import_iocs_from_json
)

# Configure Streamlit page
st.set_page_config(
    page_title="Advanced Threat Intelligence Platform",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Custom CSS for better styling
st.markdown("""
<style>
    .metric-card {
        background-color: #f0f2f6;
        padding: 1rem;
        border-radius: 0.5rem;
        border-left: 4px solid #ff6b6b;
    }
    .high-risk { border-left-color: #ff6b6b; }
    .medium-risk { border-left-color: #ffa726; }
    .low-risk { border-left-color: #66bb6a; }
    .critical-risk { border-left-color: #d32f2f; }
    
    .ioc-card {
        background-color: #ffffff;
        padding: 1rem;
        border-radius: 0.5rem;
        border: 1px solid #e0e0e0;
        margin: 0.5rem 0;
    }
    
    .sidebar .sidebar-content {
        background-color: #f8f9fa;
    }
</style>
""", unsafe_allow_html=True)

def main():
    """Main application function"""
    # Initialize database
    init_database()
    
    # Sidebar navigation
    st.sidebar.title("🛡️ Threat Intelligence Platform")
    st.sidebar.markdown("---")
    
    # Navigation menu
    pages = {
        "🏠 Dashboard": "dashboard",
        "🎯 IOC Management": "ioc_management", 
        "📰 Intelligence Feed": "intelligence_feed",
        "🔍 IOC Lookup": "ioc_lookup",
        "📊 Analytics": "analytics",
        "🌐 Data Sources": "data_sources",
        "🔗 Relationship Mapping": "relationships",
        "⚙️ Settings": "settings"
    }
    
    selected_page = st.sidebar.selectbox("Navigate to:", list(pages.keys()))
    page_key = pages[selected_page]
    
    # Collection status in sidebar
    st.sidebar.markdown("---")
    st.sidebar.subheader("🔄 Collection Status")
    
    if st.sidebar.button("Run Collection Now"):
        with st.spinner("Collecting threat intelligence..."):
            collector = OSINTCollector()
            results = collector.collect_from_all_sources()
            st.sidebar.success(f"Collection completed! Processed {len(results)} sources.")
    
    # Auto-collection toggle
    auto_collect = st.sidebar.checkbox("Auto Collection", value=False)
    if auto_collect and not collection_scheduler.running:
        collection_scheduler.start_automated_collection(interval_minutes=60)
        st.sidebar.info("Auto-collection started (60 min intervals)")
    elif not auto_collect and collection_scheduler.running:
        collection_scheduler.stop_automated_collection()
        st.sidebar.info("Auto-collection stopped")
    
    # Route to selected page
    if page_key == "dashboard":
        show_dashboard()
    elif page_key == "ioc_management":
        show_ioc_management()
    elif page_key == "intelligence_feed":
        show_intelligence_feed()
    elif page_key == "ioc_lookup":
        show_ioc_lookup()
    elif page_key == "analytics":
        show_analytics()
    elif page_key == "data_sources":
        show_data_sources()
    elif page_key == "relationships":
        show_relationships()
    elif page_key == "settings":
        show_settings()

def show_dashboard():
    """Display main dashboard"""
    st.title("🛡️ Threat Intelligence Dashboard")
    
    # Key metrics
    col1, col2, col3, col4 = st.columns(4)
    
    # Get statistics
    all_iocs = get_all_iocs(limit=10000)  # Get all for counting
    ioc_counts = get_ioc_counts_by_type()
    recent_iocs = get_recent_iocs(limit=10)
    recent_articles = get_recent_articles(limit=10)
    
    with col1:
        st.metric("Total IOCs", len(all_iocs))
    
    with col2:
        high_risk_count = sum(1 for ioc in all_iocs if ioc['severity'] in ['high', 'critical'])
        st.metric("High Risk IOCs", high_risk_count)
    
    with col3:
        st.metric("Data Sources", len(get_all_data_sources()))
    
    with col4:
        st.metric("Recent Articles", len(recent_articles))
    
    # IOC distribution chart
    st.subheader("📊 IOC Distribution by Type")
    if ioc_counts:
        fig = px.pie(
            values=list(ioc_counts.values()),
            names=list(ioc_counts.keys()),
            title="Distribution of IOC Types"
        )
        st.plotly_chart(fig, use_container_width=True)
    else:
        st.info("No IOCs found. Start collecting threat intelligence to see data.")
    
    # Recent activity
    col1, col2 = st.columns(2)
    
    with col1:
        st.subheader("🎯 Recent IOCs")
        if recent_iocs:
            for ioc in recent_iocs:
                risk_class = f"{ioc['severity']}-risk"
                st.markdown(f"""
                <div class="ioc-card {risk_class}">
                    <strong>{ioc['value']}</strong> ({ioc['type']})<br>
                    <small>Source: {ioc['source']} | {format_timestamp(ioc['first_seen'])}</small>
                </div>
                """, unsafe_allow_html=True)
        else:
            st.info("No recent IOCs found.")
    
    with col2:
        st.subheader("📰 Recent Intelligence")
        if recent_articles:
            for article in recent_articles:
                st.markdown(f"""
                <div class="ioc-card">
                    <strong><a href="{article['url']}" target="_blank">{article['title']}</a></strong><br>
                    <small>Source: {article['source_name']} | {format_timestamp(article['published_date'])}</small>
                </div>
                """, unsafe_allow_html=True)
        else:
            st.info("No recent articles found.")
    
    # Threat landscape overview
    st.subheader("🌍 Threat Landscape Overview")
    
    # Create severity distribution
    severity_counts = {}
    for ioc in all_iocs:
        severity = ioc['severity']
        severity_counts[severity] = severity_counts.get(severity, 0) + 1
    
    if severity_counts:
        fig = px.bar(
            x=list(severity_counts.keys()),
            y=list(severity_counts.values()),
            title="IOCs by Severity Level",
            color=list(severity_counts.keys()),
            color_discrete_map={
                'critical': '#d32f2f',
                'high': '#ff6b6b',
                'medium': '#ffa726',
                'low': '#66bb6a'
            }
        )
        st.plotly_chart(fig, use_container_width=True)

def show_ioc_management():
    """IOC management interface"""
    st.title("🎯 IOC Management")
    
    tab1, tab2, tab3 = st.tabs(["📋 View IOCs", "➕ Add IOC", "📤 Import/Export"])
    
    with tab1:
        st.subheader("Current IOCs")
        
        # Filters
        col1, col2, col3 = st.columns(3)
        
        with col1:
            type_filter = st.selectbox("Filter by Type", ["All"] + list(get_ioc_counts_by_type().keys()))
        
        with col2:
            severity_filter = st.selectbox("Filter by Severity", ["All", "critical", "high", "medium", "low"])
        
        with col3:
            search_term = st.text_input("Search IOCs", placeholder="Enter IOC value or source...")
        
        # Get and filter IOCs
        all_iocs = get_all_iocs(limit=1000)
        filtered_iocs = all_iocs
        
        if type_filter != "All":
            filtered_iocs = [ioc for ioc in filtered_iocs if ioc['type'] == type_filter]
        
        if severity_filter != "All":
            filtered_iocs = [ioc for ioc in filtered_iocs if ioc['severity'] == severity_filter]
        
        if search_term:
            filtered_iocs = [ioc for ioc in filtered_iocs 
                           if search_term.lower() in ioc['value'].lower() or 
                              search_term.lower() in (ioc['source'] or '').lower()]
        
        # Display IOCs
        if filtered_iocs:
            for ioc in filtered_iocs:
                with st.expander(f"{ioc['value']} ({ioc['type']}) - {ioc['severity'].upper()}"):
                    col1, col2 = st.columns(2)
                    
                    with col1:
                        st.write(f"**Type:** {ioc['type']}")
                        st.write(f"**Source:** {ioc['source']}")
                        st.write(f"**Confidence:** {ioc['confidence']}/100")
                        st.write(f"**First Seen:** {format_timestamp(ioc['first_seen'])}")
                        st.write(f"**Last Seen:** {format_timestamp(ioc['last_seen'])}")
                    
                    with col2:
                        if ioc['description']:
                            st.write(f"**Description:** {ioc['description']}")
                        if ioc['tags']:
                            st.write(f"**Tags:** {ioc['tags']}")
                        
                        # Action buttons
                        col_edit, col_delete = st.columns(2)
                        with col_edit:
                            if st.button(f"Edit", key=f"edit_{ioc['id']}"):
                                st.session_state[f"editing_{ioc['id']}"] = True
                        
                        with col_delete:
                            if st.button(f"Delete", key=f"delete_{ioc['id']}", type="secondary"):
                                delete_ioc(ioc['id'])
                                st.success("IOC deleted!")
                                st.rerun()
                    
                    # Edit form
                    if st.session_state.get(f"editing_{ioc['id']}", False):
                        with st.form(f"edit_form_{ioc['id']}"):
                            new_severity = st.selectbox("Severity", ["low", "medium", "high", "critical"], 
                                                       index=["low", "medium", "high", "critical"].index(ioc['severity']))
                            new_confidence = st.slider("Confidence", 0, 100, ioc['confidence'])
                            new_description = st.text_area("Description", value=ioc['description'] or "")
                            new_tags = st.text_input("Tags (comma-separated)", value=ioc['tags'] or "")
                            
                            if st.form_submit_button("Update IOC"):
                                update_ioc(ioc['id'], {
                                    'severity': new_severity,
                                    'confidence': new_confidence,
                                    'description': new_description,
                                    'tags': new_tags
                                })
                                st.success("IOC updated!")
                                st.session_state[f"editing_{ioc['id']}"] = False
                                st.rerun()
        else:
            st.info("No IOCs match the current filters.")
    
    with tab2:
        st.subheader("Add New IOC")
        
        with st.form("add_ioc_form"):
            col1, col2 = st.columns(2)
            
            with col1:
                ioc_value = st.text_input("IOC Value*", placeholder="e.g., 192.168.1.1, evil.com, hash...")
                ioc_type = st.selectbox("IOC Type*", ["ipv4", "ipv6", "domain", "url", "email", "md5", "sha1", "sha256", "cve"])
                severity = st.selectbox("Severity", ["low", "medium", "high", "critical"], index=1)
            
            with col2:
                source = st.text_input("Source", placeholder="e.g., manual, threat_feed")
                confidence = st.slider("Confidence", 0, 100, 50)
                tags = st.text_input("Tags (comma-separated)", placeholder="malware, apt, phishing")
            
            description = st.text_area("Description", placeholder="Additional context about this IOC...")
            
            if st.form_submit_button("Add IOC", type="primary"):
                if ioc_value and validate_ioc_input(ioc_value, ioc_type):
                    ioc_id = add_ioc(
                        value=ioc_value,
                        type=ioc_type,
                        source=source or "manual",
                        description=description,
                        tags=tags,
                        confidence=confidence,
                        severity=severity
                    )
                    
                    if ioc_id:
                        st.success(f"IOC '{ioc_value}' added successfully!")
                    else:
                        st.warning("IOC already exists and was updated.")
                else:
                    st.error("Invalid IOC value for the selected type.")
    
    with tab3:
        st.subheader("Import/Export IOCs")
        
        col1, col2 = st.columns(2)
        
        with col1:
            st.write("**Export IOCs**")
            if st.button("Export All IOCs to JSON"):
                all_iocs = get_all_iocs(limit=10000)
                json_data = export_iocs_to_json(all_iocs)
                
                st.download_button(
                    label="Download JSON",
                    data=json_data,
                    file_name=f"iocs_export_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json",
                    mime="application/json"
                )
        
        with col2:
            st.write("**Import IOCs**")
            uploaded_file = st.file_uploader("Upload JSON file", type=['json'])
            
            if uploaded_file:
                try:
                    json_data = uploaded_file.read().decode('utf-8')
                    imported_iocs = import_iocs_from_json(json_data)
                    
                    if imported_iocs:
                        st.write(f"Found {len(imported_iocs)} IOCs to import:")
                        
                        if st.button("Import IOCs"):
                            success_count = 0
                            for ioc_data in imported_iocs:
                                ioc_id = add_ioc(**ioc_data)
                                if ioc_id:
                                    success_count += 1
                            
                            st.success(f"Successfully imported {success_count} IOCs!")
                    else:
                        st.error("No valid IOCs found in the uploaded file.")
                
                except Exception as e:
                    st.error(f"Error processing file: {str(e)}")

def show_intelligence_feed():
    """Intelligence feed from articles and reports"""
    st.title("📰 Intelligence Feed")
    
    # Get recent articles
    articles = get_all_articles(limit=50)
    
    if not articles:
        st.info("No intelligence articles found. Configure data sources to start collecting.")
        return
    
    # Search and filter
    search_term = st.text_input("Search articles...", placeholder="Enter keywords to search")
    
    filtered_articles = articles
    if search_term:
        filtered_articles = [article for article in articles 
                           if search_term.lower() in article['title'].lower()]
    
    # Display articles
    for article in filtered_articles:
        with st.expander(f"📄 {article['title']}"):
            col1, col2 = st.columns([3, 1])
            
            with col1:
                st.write(f"**Source:** {article['source_name']}")
                st.write(f"**Published:** {format_timestamp(article['published_date'])}")
                st.write(f"**URL:** [{article['url']}]({article['url']})")
                
                if article['content_summary']:
                    st.write("**Summary:**")
                    st.write(article['content_summary'])
            
            with col2:
                st.write(f"**Processed:** {'✅' if article['processed'] else '❌'}")
                
                if st.button(f"Extract IOCs", key=f"extract_{article['id']}"):
                    # Extract IOCs from article content
                    content = article['raw_content'] or article['content_summary'] or ""
                    if content:
                        collector = OSINTCollector()
                        iocs = collector.extract_and_store_iocs(content, article['source_name'], article['id'])
                        st.success(f"Extracted {len(iocs)} IOCs from article!")
                    else:
                        st.warning("No content available for IOC extraction.")

def show_ioc_lookup():
    """IOC lookup and enrichment"""
    st.title("🔍 IOC Lookup & Enrichment")
    
    # Input section
    col1, col2 = st.columns([2, 1])
    
    with col1:
        lookup_value = st.text_input("Enter IOC to lookup:", placeholder="IP address, domain, hash, etc.")
    
    with col2:
        if st.button("🔍 Lookup", type="primary"):
            if lookup_value:
                perform_ioc_lookup(lookup_value)

def perform_ioc_lookup(ioc_value):
    """Perform IOC lookup and enrichment"""
    # Check if IOC exists in database
    existing_ioc = get_ioc_by_value(ioc_value)
    
    if existing_ioc:
        st.success("IOC found in database!")
        
        # Display existing IOC info
        col1, col2 = st.columns(2)
        
        with col1:
            st.write(f"**Value:** {existing_ioc['value']}")
            st.write(f"**Type:** {existing_ioc['type']}")
            st.write(f"**Severity:** {existing_ioc['severity']}")
            st.write(f"**Confidence:** {existing_ioc['confidence']}/100")
        
        with col2:
            st.write(f"**Source:** {existing_ioc['source']}")
            st.write(f"**First Seen:** {format_timestamp(existing_ioc['first_seen'])}")
            st.write(f"**Last Seen:** {format_timestamp(existing_ioc['last_seen'])}")
        
        if existing_ioc['description']:
            st.write(f"**Description:** {existing_ioc['description']}")
        
        if existing_ioc['tags']:
            st.write(f"**Tags:** {existing_ioc['tags']}")
    else:
        st.info("IOC not found in database. Performing external lookup...")
    
    # Perform enrichment
    with st.spinner("Enriching IOC with external sources..."):
        enricher = ThreatIntelligenceEnricher()
        
        # Determine IOC type
        from utils import extract_iocs_from_text
        iocs = extract_iocs_from_text(ioc_value)
        
        enrichment_data = {}
        ioc_type = None
        
        for detected_type, values in iocs.items():
            if ioc_value in values:
                ioc_type = detected_type
                break
        
        if ioc_type == 'ipv4' or ioc_type == 'ipv6':
            enrichment_data = enricher.enrich_ip_address(ioc_value)
        elif ioc_type == 'domain':
            enrichment_data = enricher.enrich_domain(ioc_value)
        elif ioc_type in ['md5', 'sha1', 'sha256']:
            enrichment_data = enricher.enrich_hash(ioc_value)
    
    # Display enrichment results
    if enrichment_data:
        st.subheader("🔬 Enrichment Results")
        
        # VirusTotal results
        if 'virustotal' in enrichment_data:
            vt_data = enrichment_data['virustotal']
            st.write("**VirusTotal Results:**")
            
            col1, col2 = st.columns(2)
            with col1:
                st.metric("Malicious Votes", vt_data.get('malicious_votes', 0))
            with col2:
                st.metric("Reputation Score", vt_data.get('reputation', 0))
        
        # Shodan results
        if 'shodan' in enrichment_data:
            shodan_data = enrichment_data['shodan']
            st.write("**Shodan Results:**")
            
            if shodan_data.get('ports'):
                st.write(f"**Open Ports:** {', '.join(map(str, shodan_data['ports']))}")
            if shodan_data.get('organization'):
                st.write(f"**Organization:** {shodan_data['organization']}")
            if shodan_data.get('country'):
                st.write(f"**Country:** {shodan_data['country']}")
        
        # Geolocation results
        if 'geolocation' in enrichment_data:
            geo_data = enrichment_data['geolocation']
            st.write("**Geolocation:**")
            
            col1, col2 = st.columns(2)
            with col1:
                if geo_data.get('country'):
                    st.write(f"**Country:** {geo_data['country']}")
                if geo_data.get('city'):
                    st.write(f"**City:** {geo_data['city']}")
            with col2:
                if geo_data.get('isp'):
                    st.write(f"**ISP:** {geo_data['isp']}")
                if geo_data.get('org'):
                    st.write(f"**Organization:** {geo_data['org']}")
    
    # Generate context and recommendations
    if ioc_type:
        context = generate_ioc_context(ioc_value, ioc_type, enrichment_data)
        
        st.subheader("📋 Analysis & Recommendations")
        
        # Risk assessment
        risk_colors = {
            'Critical': '#d32f2f',
            'High': '#ff6b6b', 
            'Medium': '#ffa726',
            'Low': '#66bb6a'
        }
        
        risk_color = risk_colors.get(context['risk_level'], '#666666')
        st.markdown(f"""
        <div style="background-color: {risk_color}; color: white; padding: 1rem; border-radius: 0.5rem; margin: 1rem 0;">
            <h3>Risk Level: {context['risk_level']}</h3>
        </div>
        """, unsafe_allow_html=True)
        
        # Recommendations
        st.write("**Recommended Actions:**")
        for rec in context['recommendations']:
            st.write(f"• {rec}")
        
        # Option to add to database
        if not existing_ioc:
            st.subheader("💾 Add to Database")
            
            with st.form("add_enriched_ioc"):
                col1, col2 = st.columns(2)
                
                with col1:
                    severity = st.selectbox("Severity", ["low", "medium", "high", "critical"])
                    confidence = st.slider("Confidence", 0, 100, 70)
                
                with col2:
                    source = st.text_input("Source", value="external_lookup")
                    tags = st.text_input("Tags", placeholder="comma-separated")
                
                description = st.text_area("Description", placeholder="Add context about this IOC...")
                
                if st.form_submit_button("Add IOC to Database"):
                    ioc_id = add_ioc(
                        value=ioc_value,
                        type=ioc_type,
                        source=source,
                        description=description,
                        tags=tags,
                        confidence=confidence,
                        severity=severity
                    )
                    
                    if ioc_id:
                        st.success("IOC added to database!")
                    else:
                        st.error("Failed to add IOC to database.")

def show_analytics():
    """Analytics and visualization dashboard"""
    st.title("📊 Threat Intelligence Analytics")
    
    # Get data for analytics
    all_iocs = get_all_iocs(limit=10000)
    ioc_counts = get_ioc_counts_by_type()
    
    if not all_iocs:
        st.info("No data available for analytics. Start collecting IOCs to see insights.")
        return
    
    # Time-based analysis
    st.subheader("📈 Temporal Analysis")
    
    # Convert IOCs to DataFrame for easier analysis
    ioc_df = pd.DataFrame([dict(ioc) for ioc in all_iocs])
    ioc_df['first_seen'] = pd.to_datetime(ioc_df['first_seen'])
    ioc_df['date'] = ioc_df['first_seen'].dt.date
    
    # IOCs over time
    daily_counts = ioc_df.groupby('date').size().reset_index(name='count')
    
    fig = px.line(daily_counts, x='date', y='count', title='IOCs Discovered Over Time')
    st.plotly_chart(fig, use_container_width=True)
    
    # IOC type distribution over time
    type_over_time = ioc_df.groupby(['date', 'type']).size().reset_index(name='count')
    
    fig = px.area(type_over_time, x='date', y='count', color='type', 
                  title='IOC Types Over Time')
    st.plotly_chart(fig, use_container_width=True)
    
    # Severity analysis
    st.subheader("⚠️ Risk Analysis")
    
    col1, col2 = st.columns(2)
    
    with col1:
        # Severity distribution
        severity_counts = ioc_df['severity'].value_counts()
        
        fig = px.pie(values=severity_counts.values, names=severity_counts.index,
                     title="IOCs by Severity Level",
                     color_discrete_map={
                         'critical': '#d32f2f',
                         'high': '#ff6b6b',
                         'medium': '#ffa726',
                         'low': '#66bb6a'
                     })
        st.plotly_chart(fig, use_container_width=True)
    
    with col2:
        # Confidence distribution
        fig = px.histogram(ioc_df, x='confidence', nbins=20, 
                          title='Confidence Score Distribution')
        st.plotly_chart(fig, use_container_width=True)
    
    # Source analysis
    st.subheader("📡 Source Analysis")
    
    source_counts = ioc_df['source'].value_counts().head(10)
    
    fig = px.bar(x=source_counts.index, y=source_counts.values,
                 title='Top 10 IOC Sources')
    st.plotly_chart(fig, use_container_width=True)
    
    # Tag analysis (word cloud)
    st.subheader("🏷️ Tag Analysis")
    
    all_tags = []
    for tags in ioc_df['tags'].dropna():
        if tags:
            all_tags.extend([tag.strip() for tag in tags.split(',')])
    
    if all_tags:
        # Create word cloud
        wordcloud = WordCloud(width=800, height=400, background_color='white').generate(' '.join(all_tags))
        
        fig, ax = plt.subplots(figsize=(10, 5))
        ax.imshow(wordcloud, interpolation='bilinear')
        ax.axis('off')
        st.pyplot(fig)
    else:
        st.info("No tags found in IOCs.")

def show_data_sources():
    """Data source management"""
    st.title("🌐 Data Source Management")
    
    tab1, tab2 = st.tabs(["📋 Current Sources", "➕ Add Source"])
    
    with tab1:
        st.subheader("Configured Data Sources")
        
        sources = get_all_data_sources()
        
        if sources:
            for source in sources:
                with st.expander(f"{'🟢' if source['is_active'] else '🔴'} {source['name']} ({source['type']})"):
                    col1, col2 = st.columns(2)
                    
                    with col1:
                        st.write(f"**Type:** {source['type']}")
                        st.write(f"**URL:** {source['url']}")
                        st.write(f"**Polling Interval:** {source['polling_interval_minutes']} minutes")
                        st.write(f"**Last Polled:** {format_timestamp(source['last_polled']) if source['last_polled'] else 'Never'}")
                    
                    with col2:
                        st.write(f"**Status:** {'Active' if source['is_active'] else 'Inactive'}")
                        if source['description']:
                            st.write(f"**Description:** {source['description']}")
                        
                        # Action buttons
                        col_toggle, col_delete = st.columns(2)
                        
                        with col_toggle:
                            new_status = not source['is_active']
                            action_text = "Activate" if new_status else "Deactivate"
                            
                            if st.button(action_text, key=f"toggle_{source['id']}"):
                                toggle_data_source_activity(source['id'], new_status)
                                st.success(f"Source {action_text.lower()}d!")
                                st.rerun()
                        
                        with col_delete:
                            if st.button("Delete", key=f"delete_{source['id']}", type="secondary"):
                                delete_data_source(source['id'])
                                st.success("Source deleted!")
                                st.rerun()
        else:
            st.info("No data sources configured.")
    
    with tab2:
        st.subheader("Add New Data Source")
        
        with st.form("add_source_form"):
            source_name = st.text_input("Source Name*", placeholder="e.g., Krebs on Security")
            source_type = st.selectbox("Source Type*", ["rss", "api", "web_scrape"])
            source_url = st.text_input("URL*", placeholder="https://...")
            
            col1, col2 = st.columns(2)
            
            with col1:
                polling_interval = st.number_input("Polling Interval (minutes)", min_value=5, value=60)
            
            with col2:
                api_key = st.text_input("API Key (if required)", type="password")
            
            description = st.text_area("Description", placeholder="Brief description of this source...")
            
            if st.form_submit_button("Add Data Source", type="primary"):
                if source_name and source_url:
                    source_id = add_data_source(
                        name=source_name,
                        type=source_type,
                        url=source_url,
                        api_key=api_key if api_key else None,
                        polling_interval_minutes=polling_interval,
                        description=description
                    )
                    
                    if source_id:
                        st.success(f"Data source '{source_name}' added successfully!")
                    else:
                        st.error("Failed to add data source. Name might already exist.")
                else:
                    st.error("Please provide source name and URL.")
        
        # Predefined sources
        st.subheader("🚀 Quick Add - Predefined Sources")
        
        predefined_sources = [
            {"name": "Krebs on Security", "type": "rss", "url": "https://krebsonsecurity.com/feed/"},
            {"name": "Threatpost", "type": "rss", "url": "https://threatpost.com/feed/"},
            {"name": "Dark Reading", "type": "rss", "url": "https://www.darkreading.com/rss.xml"},
            {"name": "Security Week", "type": "rss", "url": "https://www.securityweek.com/feed/"},
            {"name": "The Hacker News", "type": "rss", "url": "https://feeds.feedburner.com/TheHackersNews"}
        ]
        
        for source in predefined_sources:
            col1, col2 = st.columns([3, 1])
            
            with col1:
                st.write(f"**{source['name']}** ({source['type']})")
                st.write(f"URL: {source['url']}")
            
            with col2:
                if st.button("Add", key=f"add_predefined_{source['name']}"):
                    source_id = add_data_source(
                        name=source['name'],
                        type=source['type'],
                        url=source['url'],
                        polling_interval_minutes=60
                    )
                    
                    if source_id:
                        st.success(f"Added {source['name']}!")
                        st.rerun()
                    else:
                        st.warning(f"{source['name']} already exists.")

def show_relationships():
    """Relationship mapping and visualization"""
    st.title("🔗 Relationship Mapping")
    
    st.info("This feature shows relationships between IOCs, articles, and other entities. Full implementation would include interactive network graphs.")
    
    # Simple relationship viewer
    st.subheader("🔍 Explore Relationships")
    
    # Get all IOCs for selection
    all_iocs = get_all_iocs(limit=100)
    
    if all_iocs:
        ioc_options = {f"{ioc['value']} ({ioc['type']})": ioc['id'] for ioc in all_iocs}
        selected_ioc = st.selectbox("Select IOC to explore relationships:", list(ioc_options.keys()))
        
        if selected_ioc:
            ioc_id = ioc_options[selected_ioc]
            relationships = get_relationships_for_item(ioc_id, 'ioc')
            
            if relationships:
                st.write(f"Found {len(relationships)} relationships:")
                
                for rel in relationships:
                    st.write(f"• {rel['relationship_type']}: {rel['description'] or 'No description'}")
            else:
                st.info("No relationships found for this IOC.")
    else:
        st.info("No IOCs available for relationship mapping.")

def show_settings():
    """Application settings"""
    st.title("⚙️ Settings")
    
    tab1, tab2, tab3 = st.tabs(["🔑 API Keys", "🎛️ General", "📊 Database"])
    
    with tab1:
        st.subheader("API Configuration")
        
        with st.form("api_settings"):
            vt_key = st.text_input("VirusTotal API Key", 
                                  value=get_setting('virustotal_api_key') or '',
                                  type="password",
                                  help="Get your free API key from VirusTotal")
            
            shodan_key = st.text_input("Shodan API Key",
                                      value=get_setting('shodan_api_key') or '',
                                      type="password", 
                                      help="Get your API key from Shodan")
            
            if st.form_submit_button("Save API Keys"):
                update_setting('virustotal_api_key', vt_key)
                update_setting('shodan_api_key', shodan_key)
                st.success("API keys saved!")
    
    with tab2:
        st.subheader("General Settings")
        
        with st.form("general_settings"):
            default_confidence = st.slider("Default Confidence Score", 0, 100, 
                                          int(get_setting('default_confidence') or 50))
            
            default_severity = st.selectbox("Default Severity Level",
                                          ["low", "medium", "high", "critical"],
                                          index=["low", "medium", "high", "critical"].index(
                                              get_setting('default_severity') or 'medium'))
            
            if st.form_submit_button("Save General Settings"):
                update_setting('default_confidence', str(default_confidence))
                update_setting('default_severity', default_severity)
                st.success("Settings saved!")
    
    with tab3:
        st.subheader("Database Management")
        
        # Database statistics
        all_iocs = get_all_iocs(limit=10000)
        all_articles = get_all_articles(limit=10000)
        all_sources = get_all_data_sources()
        
        col1, col2, col3 = st.columns(3)
        
        with col1:
            st.metric("Total IOCs", len(all_iocs))
        
        with col2:
            st.metric("Total Articles", len(all_articles))
        
        with col3:
            st.metric("Data Sources", len(all_sources))
        
        st.markdown("---")
        
        # Database actions
        col1, col2 = st.columns(2)
        
        with col1:
            if st.button("🗑️ Clear All IOCs", type="secondary"):
                if st.checkbox("I understand this will delete all IOCs"):
                    # This would require a database function to clear IOCs
                    st.warning("This feature would clear all IOCs from the database.")
        
        with col2:
            if st.button("📤 Export Database", type="primary"):
                # Export functionality
                st.info("Database export functionality would be implemented here.")

if __name__ == "__main__":
    main()

